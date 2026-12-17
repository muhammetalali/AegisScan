from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from django.db import transaction

from django_project.assets.models import Asset, AssetAuthorization
from django_project.scans.models import Scan

from .scope_authorization import ScopeAuthorizationError, require_authorized_target
from .dynamic_egress import DynamicEgressError, authorize_dynamic_egress


_NETWORK_SCAN_TYPES = {Scan.Type.IP, Scan.Type.URL, Scan.Type.NETWORK}


def _first_string(value: Any) -> str:
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return ''


def asset_target(asset: Asset) -> str:
    configuration = asset.configuration or {}
    return _first_string(
        configuration.get('url')
        or configuration.get('host')
        or configuration.get('ip')
        or configuration.get('domain')
        or configuration.get('cidr')
        or configuration.get('target')
        or configuration.get('repo_url')
        or configuration.get('path')
    )


def _requested_scan_target(scan: Scan) -> str:
    config = scan.config or {}
    return _first_string(
        config.get('target')
        or config.get('host')
        or config.get('ip')
        or config.get('url')
        or config.get('domain')
        or config.get('cidr')
        or config.get('repo_url')
        or config.get('path')
    )


def _remote_code_repository(scan: Scan, asset: Asset, authorized_target: str) -> tuple[bool, str]:
    """Return whether CODE execution clones the exact authorized HTTPS target."""
    if scan.scan_type != Scan.Type.CODE:
        return False, ''
    repo_url = (asset.configuration or {}).get('repo_url')
    if not repo_url:
        return False, ''
    if not isinstance(repo_url, str) or not repo_url.strip():
        return False, 'Execution blocked: code repository configuration is invalid.'
    repo_url = repo_url.strip()
    if authorized_target != repo_url or asset_target(asset) != repo_url:
        return False, 'Execution blocked: code repository does not match the bound authorization target.'
    try:
        parsed = urlsplit(repo_url)
        parsed.port
    except ValueError:
        return False, 'Execution blocked: code repository URL is invalid.'
    if parsed.scheme.lower() != 'https' or not parsed.hostname:
        return False, 'Execution blocked: code repository checkout requires an HTTPS destination.'
    if parsed.username is not None or parsed.password is not None:
        return False, 'Execution blocked: code repository credentials in URLs are not supported.'
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        address = None
    ipv4_mapped = getattr(address, 'ipv4_mapped', None) if address is not None else None
    if ipv4_mapped is not None:
        address = ipv4_mapped
    if address is not None and (address.is_loopback or address.is_unspecified):
        return False, 'Execution blocked: code repository cannot target loopback or an unspecified address.'
    return True, ''


def _require_worker_egress(
    target: str,
    *,
    url: bool = False,
    approved_target: str = '',
    approved_addresses: tuple[str, ...] = (),
) -> tuple[bool, str]:
    try:
        destinations = require_authorized_target(
            target,
            url=url,
            resolve_dns=True,
            approved_target=approved_target or None,
            approved_addresses=approved_addresses,
        )
        authorize_dynamic_egress(destinations)
    except (ScopeAuthorizationError, DynamicEgressError) as exc:
        return False, f'Execution blocked: {exc}'
    return True, ''


def require_bound_scan_authorization(scan_id: str) -> tuple[Scan | None, str, AssetAuthorization | None]:
    """Resolve the immutable authorization bound to a scan.

    Database identity and authorization checks are performed under row locks.
    DNS/egress resolution is deliberately performed after those locks are
    released so resolver latency cannot hold PostgreSQL rows hostage.
    """
    with transaction.atomic():
        scan = Scan.objects.select_for_update().select_related('project', 'initiated_by').get(pk=scan_id)
        if not scan.asset_id:
            return None, 'Execution blocked: scan has no persisted asset.', None
        if not scan.authorization_decision_id:
            return None, 'Execution blocked: scan has no bound asset authorization decision.', None
        asset = Asset.objects.select_for_update().get(pk=scan.asset_id)
        decision = AssetAuthorization.objects.select_for_update().get(pk=scan.authorization_decision_id)
        latest = AssetAuthorization.objects.filter(asset=asset).order_by('-created_at', '-id').first()
        if decision.asset_identity_snapshot != asset.id:
            return None, 'Execution blocked: authorization decision is not bound to the current asset identity.', None
        if latest is None or latest.id != decision.id:
            return None, 'Execution blocked: bound authorization decision is no longer the latest asset decision.', None
        if decision.authorized is not True or not decision.is_currently_valid:
            return None, 'Execution blocked: bound authorization decision is not currently valid.', None
        current_target = asset_target(asset)
        authorized_target = _first_string(decision.target_snapshot)
        requested_target = _requested_scan_target(scan)
        if not authorized_target:
            return None, 'Execution blocked: authorization decision has no target snapshot.', None
        if current_target != authorized_target:
            return None, 'Execution blocked: asset target no longer matches the bound authorization decision.', None
        if requested_target and requested_target != authorized_target:
            return None, 'Execution blocked: scan target no longer matches the bound authorization decision.', None
        remote_code, reason = _remote_code_repository(scan, asset, authorized_target)
        if reason:
            return None, reason, None
        needs_egress_check = scan.scan_type in _NETWORK_SCAN_TYPES or remote_code
        is_url_scan = scan.scan_type == Scan.Type.URL or remote_code
        resolved = (asset.configuration or {}).get('resolved_ips') or []
        approved_addresses = tuple(str(item) for item in resolved if isinstance(item, str))

    if needs_egress_check:
        ok, reason = _require_worker_egress(
            authorized_target,
            url=is_url_scan,
            approved_target=authorized_target,
            approved_addresses=approved_addresses,
        )
        if not ok:
            return None, reason, None
    return scan, authorized_target, decision


def authorization_snapshot(decision: AssetAuthorization) -> dict[str, Any]:
    return {
        'authorization_decision_id': str(decision.id),
        'authorization_target': decision.target_snapshot,
        'authorization_correlation_id': str(decision.correlation_id),
        'authorization_request_id': str(decision.request_id),
        'authorization_expires_at': decision.expires_at.isoformat() if decision.expires_at else None,
        'authorization_valid_from': decision.valid_from.isoformat() if decision.valid_from else None,
    }


def current_asset_authorization(asset: Asset, expected_target: str = '') -> tuple[AssetAuthorization | None, str]:
    """Return the current immutable grant only when identity and target still match."""
    decision = AssetAuthorization.objects.filter(asset=asset).order_by('-created_at', '-id').first()
    if decision is None:
        return None, 'Execution blocked: asset has no authoritative authorization decision.'
    if decision.asset_identity_snapshot != asset.id:
        return None, 'Execution blocked: authorization decision is not bound to the current asset identity.'
    if decision.authorized is not True or not decision.is_currently_valid:
        return None, 'Execution blocked: latest authorization decision is not currently valid.'
    target = asset_target(asset)
    if not target or target != _first_string(decision.target_snapshot):
        return None, 'Execution blocked: asset target does not match the authorization snapshot.'
    if expected_target and _first_string(expected_target) != target:
        return None, 'Execution blocked: requested target does not match the authorization snapshot.'
    return decision, ''


def require_bound_validation_authorization(validation) -> tuple[Asset | None, str, AssetAuthorization | None]:
    """Resolve a ValidationRun against its immutable, still-current authorization grant."""
    finding = validation.finding
    asset = finding.asset if finding else None
    if asset is None:
        return None, 'Execution blocked: validation finding has no persisted asset.', None
    if not validation.authorization_decision_id:
        return None, 'Execution blocked: validation has no bound asset authorization decision.', None
    decision, reason = current_asset_authorization(asset, validation.target_value)
    if decision is None:
        return None, reason, None
    if decision.id != validation.authorization_decision_id:
        return None, 'Execution blocked: bound authorization decision is no longer the latest asset decision.', None
    resolved = (asset.configuration or {}).get('resolved_ips') or []
    ok, reason = _require_worker_egress(
        decision.target_snapshot,
        url=(validation.target_type or '').strip().lower() == 'url',
        approved_target=decision.target_snapshot,
        approved_addresses=tuple(str(item) for item in resolved if isinstance(item, str)),
    )
    if not ok:
        return None, reason, None
    return asset, decision.target_snapshot, decision


def revalidate_bound_authorization(scan: Scan, decision: AssetAuthorization) -> tuple[bool, str]:
    """Re-check durable authorization, then egress policy, before evidence commit."""
    with transaction.atomic():
        asset = Asset.objects.select_for_update().get(pk=scan.asset_id)
        latest = AssetAuthorization.objects.select_for_update().filter(asset=asset).order_by('-created_at', '-id').first()
        if latest is None or latest.id != decision.id:
            return False, 'Execution blocked: authorization was superseded before evidence persistence.'
        if latest.authorized is not True or not latest.is_currently_valid:
            return False, 'Execution blocked: authorization is no longer valid before evidence persistence.'
        if asset_target(asset) != decision.target_snapshot:
            return False, 'Execution blocked: asset target changed before evidence persistence.'
        target = decision.target_snapshot
        remote_code, reason = _remote_code_repository(scan, asset, target)
        if reason:
            return False, reason
        needs_egress_check = scan.scan_type in _NETWORK_SCAN_TYPES or remote_code
        is_url_scan = scan.scan_type == Scan.Type.URL or remote_code
        resolved = (asset.configuration or {}).get('resolved_ips') or []
        approved_addresses = tuple(str(item) for item in resolved if isinstance(item, str))

    if needs_egress_check:
        ok, reason = _require_worker_egress(
            target,
            url=is_url_scan,
            approved_target=decision.target_snapshot,
            approved_addresses=approved_addresses,
        )
        if not ok:
            return False, reason.replace('Execution blocked: ', 'Execution blocked before evidence persistence: ', 1)
    return True, ''


def utcnow() -> datetime:
    return datetime.now(timezone.utc)

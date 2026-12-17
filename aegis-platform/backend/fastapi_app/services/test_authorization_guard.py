from __future__ import annotations

import socket
from datetime import timedelta
from unittest.mock import Mock

import pytest
from django.utils import timezone

from django_project.assets.models import Asset, AssetAuthorization
from django_project.evidence.models import Evidence
from django_project.projects.models import Project
from django_project.scans.models import Scan, ScanEngineExecution
from django_project.users.models import User
from fastapi_app.services import authorization_guard, scope_authorization
from fastapi_app.services.authorization_guard import require_bound_scan_authorization, revalidate_bound_authorization
from fastapi_app.tasks import advanced_scans, security_scan


def _dns_answer(address: str):
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    sockaddr = (address, 0, 0, 0) if family == socket.AF_INET6 else (address, 0)
    return (family, socket.SOCK_STREAM, 6, '', sockaddr)


@pytest.mark.django_db
def test_mutable_configuration_flag_never_grants_execution(monkeypatch):
    user = User.objects.create_user(email='guard-negative@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Negative', slug='guard-negative', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Target', slug='target', type=Asset.Type.IP_ADDRESS, configuration={'host': 'aegis-scan-target', 'authorized': True})
    scan = Scan.objects.create(project=project, name='Blocked scan', scan_type=Scan.Type.IP, asset=asset, engines=['nmap'], config={'target': 'aegis-scan-target'}, initiated_by=user, status=Scan.Status.QUEUED)
    tool = Mock(); monkeypatch.setattr(security_scan, 'get_tool', lambda name: tool)

    result = security_scan.run_nmap_scan.run(str(scan.id))
    scan.refresh_from_db()

    assert result['status'] == 'blocked'
    assert scan.status == Scan.Status.FAILED
    assert tool.run.called is False
    assert ScanEngineExecution.objects.filter(scan=scan).count() == 0
    assert Evidence.objects.filter(scan=scan).count() == 0


@pytest.mark.django_db
def test_expired_authorization_is_blocked(monkeypatch):
    user = User.objects.create_user(email='guard-expired@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Expired', slug='guard-expired', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Target', slug='target', type=Asset.Type.IP_ADDRESS, configuration={'host': 'aegis-scan-target'})
    decision = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=True, target_snapshot='aegis-scan-target', reason='expired test', expires_at=timezone.now() - timedelta(seconds=1))
    scan = Scan.objects.create(project=project, name='Expired scan', scan_type=Scan.Type.IP, asset=asset, authorization_decision=decision, engines=['nmap'], config={'target': 'aegis-scan-target'}, initiated_by=user, status=Scan.Status.QUEUED)
    tool = Mock(); monkeypatch.setattr(security_scan, 'get_tool', lambda name: tool)

    result = security_scan.run_nmap_scan.run(str(scan.id))
    scan.refresh_from_db()

    assert result['status'] == 'blocked'
    assert scan.status == Scan.Status.FAILED
    assert tool.run.called is False


@pytest.mark.django_db
def test_superseded_authorization_blocks_queued_scan(monkeypatch):
    user = User.objects.create_user(email='guard-revoked@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Revoked', slug='guard-revoked', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Target', slug='target', type=Asset.Type.IP_ADDRESS, configuration={'host': 'aegis-scan-target', 'authorized': True})
    granted = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=True, target_snapshot='aegis-scan-target', reason='grant')
    scan = Scan.objects.create(project=project, name='Queued scan', scan_type=Scan.Type.IP, asset=asset, authorization_decision=granted, engines=['nmap'], config={'target': 'aegis-scan-target'}, initiated_by=user, status=Scan.Status.QUEUED)
    revoked = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=False, target_snapshot='aegis-scan-target', reason='revoked', supersedes=granted)
    asset.configuration = {**asset.configuration, 'authorized': False}; asset.save(update_fields=['configuration', 'updated_at'])
    tool = Mock(); monkeypatch.setattr(security_scan, 'get_tool', lambda name: tool)

    bound_scan, reason, decision = require_bound_scan_authorization(str(scan.id))
    assert bound_scan is None
    assert 'latest asset decision' in reason
    assert decision is None

    result = security_scan.run_nmap_scan.run(str(scan.id)); scan.refresh_from_db()
    assert result['status'] == 'blocked'; assert scan.status == Scan.Status.FAILED; assert tool.run.called is False; assert revoked.id != granted.id


@pytest.mark.django_db
def test_masscan_requires_authoritative_decision(monkeypatch):
    user = User.objects.create_user(email='guard-masscan@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Masscan', slug='guard-masscan', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Network target', slug='network-target', type=Asset.Type.NETWORK_RANGE, configuration={'cidr': 'aegis-scan-target', 'authorized': True})
    scan = Scan.objects.create(project=project, name='Masscan', scan_type=Scan.Type.NETWORK, asset=asset, engines=['masscan'], config={'host': 'aegis-scan-target'}, initiated_by=user, status=Scan.Status.QUEUED)
    tool = Mock(); monkeypatch.setattr(advanced_scans, 'run_masscan_with_provider', tool)

    result = advanced_scans.run_masscan_scan.run(str(scan.id))
    scan.refresh_from_db()

    assert result['status'] == 'failed'
    assert 'authorization' in result['error'].lower()
    assert tool.called is False


@pytest.mark.django_db
def test_worker_blocks_authorized_hostname_resolving_to_metadata(monkeypatch):
    monkeypatch.setenv('AUTHORIZED_SCAN_TARGETS', 'approved.example')
    monkeypatch.setattr(
        scope_authorization.socket,
        'getaddrinfo',
        lambda *_args, **_kwargs: [_dns_answer('169.254.169.254')],
    )

    user = User.objects.create_user(email='guard-egress@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Egress', slug='guard-egress', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Approved hostname', slug='approved-hostname', type=Asset.Type.IP_ADDRESS, configuration={'host': 'approved.example'})
    decision = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=True, target_snapshot='approved.example', reason='egress test grant')
    scan = Scan.objects.create(project=project, name='Metadata pivot', scan_type=Scan.Type.IP, asset=asset, authorization_decision=decision, engines=['nmap'], config={'target': 'approved.example'}, initiated_by=user, status=Scan.Status.QUEUED)
    tool = Mock(); monkeypatch.setattr(security_scan, 'get_tool', lambda name: tool)

    bound_scan, reason, bound_decision = require_bound_scan_authorization(str(scan.id))
    assert bound_scan is None
    assert bound_decision is None
    assert 'non-global destination' in reason

    result = security_scan.run_nmap_scan.run(str(scan.id)); scan.refresh_from_db()
    assert result['status'] == 'blocked'
    assert scan.status == Scan.Status.FAILED
    assert tool.run.called is False
    assert ScanEngineExecution.objects.filter(scan=scan).count() == 0
    assert Evidence.objects.filter(scan=scan).count() == 0


@pytest.mark.django_db
def test_worker_allows_private_dns_only_with_explicit_cidr(monkeypatch):
    monkeypatch.setenv('AUTHORIZED_SCAN_TARGETS', 'internal.example,10.0.0.0/8')
    monkeypatch.setattr(
        scope_authorization.socket,
        'getaddrinfo',
        lambda *_args, **_kwargs: [_dns_answer('10.10.20.30')],
    )

    user = User.objects.create_user(email='guard-private@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Private', slug='guard-private', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Private hostname', slug='private-hostname', type=Asset.Type.IP_ADDRESS, configuration={'host': 'internal.example'})
    decision = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=True, target_snapshot='internal.example', reason='private CIDR grant')
    scan = Scan.objects.create(project=project, name='Private target', scan_type=Scan.Type.IP, asset=asset, authorization_decision=decision, engines=['nmap'], config={'target': 'internal.example'}, initiated_by=user, status=Scan.Status.QUEUED)

    bound_scan, target, bound_decision = require_bound_scan_authorization(str(scan.id))
    assert bound_scan is not None
    assert bound_scan.id == scan.id
    assert target == 'internal.example'
    assert bound_decision.id == decision.id


@pytest.mark.django_db
def test_bound_asset_authorization_supplies_dynamic_exact_private_ip_scope(monkeypatch):
    monkeypatch.delenv('AUTHORIZED_SCAN_TARGETS', raising=False)
    user = User.objects.create_user(email='guard-dynamic-scope@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Guard Dynamic Scope', slug='guard-dynamic-scope', owner=user)
    asset = Asset.objects.create(
        project=project,
        owner=user,
        name='Private approved IP',
        slug='private-approved-ip',
        type=Asset.Type.IP_ADDRESS,
        configuration={'host': '10.10.20.30'},
    )
    decision = AssetAuthorization.objects.create(
        asset=asset,
        actor=user,
        authorized=True,
        target_snapshot='10.10.20.30',
        reason='governed exact private target',
    )
    scan = Scan.objects.create(
        project=project,
        name='Dynamic private target',
        scan_type=Scan.Type.IP,
        asset=asset,
        authorization_decision=decision,
        engines=['nmap'],
        config={'target': '10.10.20.30'},
        initiated_by=user,
        status=Scan.Status.QUEUED,
    )
    bound_scan, target, bound_decision = require_bound_scan_authorization(str(scan.id))
    assert bound_scan is not None
    assert bound_scan.id == scan.id
    assert target == '10.10.20.30'
    assert bound_decision is not None
    assert bound_decision.id == decision.id


def _create_code_scan(target_value: str, *, remote: bool = True):
    user = User.objects.create_user(
        email='guard-code-repository@example.invalid',
        password='Strong-Test-Password-123!',
    )
    project = Project.objects.create(name='Guard Code Repository', slug='guard-code-repository', owner=user)
    asset = Asset.objects.create(
        project=project,
        owner=user,
        name='Approved repository',
        slug='approved-repository',
        type=Asset.Type.SOURCE_CODE,
        configuration={'repo_url': target_value} if remote else {'path': target_value},
    )
    decision = AssetAuthorization.objects.create(
        asset=asset,
        actor=user,
        authorized=True,
        target_snapshot=target_value,
        reason='governed code repository grant',
    )
    scan = Scan.objects.create(
        project=project,
        name='Repository analysis',
        scan_type=Scan.Type.CODE,
        asset=asset,
        authorization_decision=decision,
        engines=['semgrep'],
        config={'repo_url': target_value} if remote else {'path': target_value},
        initiated_by=user,
        status=Scan.Status.QUEUED,
    )
    return scan, decision


@pytest.mark.django_db
def test_code_repository_uses_bound_snapshot_dns_and_dynamic_egress(monkeypatch):
    repo_url = 'https://repo.example.test/org/repo.git'
    scan, decision = _create_code_scan(repo_url)
    monkeypatch.setattr(
        scope_authorization.socket,
        'getaddrinfo',
        lambda *_args, **_kwargs: [_dns_answer('93.184.216.34')],
    )
    egress = Mock()
    monkeypatch.setattr(authorization_guard, 'authorize_dynamic_egress', egress)

    bound_scan, target, bound_decision = require_bound_scan_authorization(str(scan.id))

    assert bound_scan is not None and bound_scan.id == scan.id
    assert target == repo_url
    assert bound_decision is not None and bound_decision.id == decision.id
    assert bound_decision.target_snapshot == repo_url
    egress.assert_called_once_with(('93.184.216.34',))

    ok, reason = revalidate_bound_authorization(scan, decision)
    assert ok is True and reason == ''
    assert egress.call_count == 2


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('repo_url', 'resolved_address', 'expected_reason'),
    (
        ('https://127.0.0.1/org/repo.git', None, 'loopback'),
        ('https://repo.example.test/org/repo.git', '10.20.30.40', 'non-global destination'),
    ),
)
def test_code_repository_rejects_loopback_and_unapproved_private_destinations(
    monkeypatch, repo_url, resolved_address, expected_reason
):
    monkeypatch.delenv('AUTHORIZED_SCAN_TARGETS', raising=False)
    monkeypatch.delenv('AEGIS_LAB_NETWORK_CIDRS', raising=False)
    scan, _decision = _create_code_scan(repo_url)
    dns = Mock(return_value=[_dns_answer(resolved_address)] if resolved_address else [])
    monkeypatch.setattr(scope_authorization.socket, 'getaddrinfo', dns)
    egress = Mock()
    monkeypatch.setattr(authorization_guard, 'authorize_dynamic_egress', egress)

    bound_scan, reason, bound_decision = require_bound_scan_authorization(str(scan.id))

    assert bound_scan is None
    assert bound_decision is None
    assert expected_reason in reason
    egress.assert_not_called()
    if resolved_address is None:
        dns.assert_not_called()


@pytest.mark.django_db
@pytest.mark.parametrize(
    'repo_url',
    (
        'http://repo.example.test/org/repo.git',
        'ssh://git@repo.example.test/org/repo.git',
        'git@repo.example.test:org/repo.git',
    ),
)
def test_code_repository_rejects_insecure_schemes_before_dns_or_egress(monkeypatch, repo_url):
    scan, _decision = _create_code_scan(repo_url)
    dns = Mock()
    monkeypatch.setattr(scope_authorization.socket, 'getaddrinfo', dns)
    egress = Mock()
    monkeypatch.setattr(authorization_guard, 'authorize_dynamic_egress', egress)

    bound_scan, reason, bound_decision = require_bound_scan_authorization(str(scan.id))

    assert bound_scan is None
    assert bound_decision is None
    assert 'requires an HTTPS destination' in reason
    dns.assert_not_called()
    egress.assert_not_called()


@pytest.mark.django_db
def test_local_code_source_keeps_snapshot_checks_without_network_egress(monkeypatch):
    scan, decision = _create_code_scan('/tmp/approved-source', remote=False)
    egress = Mock()
    monkeypatch.setattr(authorization_guard, '_require_worker_egress', egress)

    bound_scan, target, bound_decision = require_bound_scan_authorization(str(scan.id))

    assert bound_scan is not None and bound_scan.id == scan.id
    assert target == '/tmp/approved-source'
    assert bound_decision is not None and bound_decision.id == decision.id
    egress.assert_not_called()

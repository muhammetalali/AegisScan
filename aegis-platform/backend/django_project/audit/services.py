from __future__ import annotations

import os
import threading
import ipaddress
from contextlib import contextmanager
from typing import Any

from django.db import connection, transaction

from .models import AuditLog


_CHAIN_LOCK_KEY = 0x4145474953415544
_LOCAL_CHAIN_LOCK = threading.Lock()


def _get_trusted_proxies() -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    raw = os.getenv('AEGIS_TRUSTED_PROXIES', '').strip()
    if not raw:
        return []
    networks = []
    for item in raw.split(','):
        item = item.strip()
        if not item:
            continue
        try:
            if '/' in item:
                networks.append(ipaddress.ip_network(item, strict=False))
            else:
                address = ipaddress.ip_address(item)
                suffix = '/128' if address.version == 6 else '/32'
                networks.append(ipaddress.ip_network(item + suffix, strict=False))
        except ValueError:
            continue
    return networks


def _is_trusted_proxy(ip_str: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in network for network in networks)


def client_ip_from_request(request: Any) -> str:
    meta = getattr(request, 'META', {})

    # Priority 1: X-Real-IP set by the trusted Nginx front-end proxy.
    x_real_ip = meta.get('HTTP_X_REAL_IP', '').strip()
    if x_real_ip:
        try:
            ipaddress.ip_address(x_real_ip)
            return x_real_ip
        except ValueError:
            pass

    # Priority 2: REMOTE_ADDR from the immediate connection.
    # When trusted proxies are configured and REMOTE_ADDR is one of them,
    # defer to X-Forwarded-For to find the original client.
    trusted_proxies = _get_trusted_proxies()
    remote_addr = meta.get('REMOTE_ADDR', '').strip()
    if remote_addr:
        try:
            ipaddress.ip_address(remote_addr)
        except ValueError:
            remote_addr = ''
        else:
            if not trusted_proxies or not _is_trusted_proxy(remote_addr, trusted_proxies):
                return remote_addr

    # Priority 3: X-Forwarded-For only when the validated direct peer is an
    # explicitly trusted proxy. Never trust XFF merely because proxy
    # configuration exists: without a trusted peer it is attacker-controlled.
    forwarded = meta.get('HTTP_X_FORWARDED_FOR', '')
    candidates = [value.strip() for value in forwarded.split(',') if value.strip()]
    if candidates and remote_addr and _is_trusted_proxy(remote_addr, trusted_proxies):
        for candidate in reversed(candidates):
            try:
                ipaddress.ip_address(candidate)
            except ValueError:
                continue
            if not _is_trusted_proxy(candidate, trusted_proxies):
                return candidate

    return '127.0.0.1'


@contextmanager
def _serialize_chain_append():
    if connection.vendor == 'postgresql':
        with connection.cursor() as cursor:
            cursor.execute('SELECT pg_advisory_xact_lock(%s)', [_CHAIN_LOCK_KEY])
        yield
        return
    with _LOCAL_CHAIN_LOCK:
        yield


@transaction.atomic
def append_audit(**values: Any) -> AuditLog:
    """Append one immutable, hash-linked audit record under a database lock."""
    with _serialize_chain_append():
        previous = AuditLog.objects.order_by('-chain_index').only('chain_index', 'entry_hash').first()
        previous_hash = previous.entry_hash if previous else ''
        metadata = dict(values.pop('metadata', {}) or {})
        user = values.get('user')
        user_id = values.get('user_id') or getattr(user, 'pk', None)
        if user_id is not None:
            metadata.setdefault('actor_id_snapshot', str(user_id))
        impersonated = values.get('impersonated_by')
        impersonated_id = values.get('impersonated_by_id') or getattr(impersonated, 'pk', None)
        if impersonated_id is not None:
            metadata.setdefault('impersonated_by_id_snapshot', str(impersonated_id))
        entry = AuditLog(
            chain_index=(previous.chain_index + 1) if previous else 1,
            previous_hash=previous_hash,
            metadata=metadata,
            **values,
        )
        entry.entry_hash = AuditLog.calculate_hash(entry, previous_hash)
        entry.save(_append_only=True, force_insert=True)
        return entry


def verify_audit_chain() -> tuple[bool, str]:
    previous_hash = ''
    expected_index = 1
    for entry in AuditLog.objects.order_by('chain_index').iterator():
        if entry.chain_index != expected_index:
            return False, f'chain index gap at {entry.id}'
        if entry.previous_hash != previous_hash:
            return False, f'previous hash mismatch at {entry.id}'
        expected = AuditLog.calculate_hash(entry, previous_hash)
        if entry.entry_hash != expected:
            return False, f'entry hash mismatch at {entry.id}'
        previous_hash = entry.entry_hash
        expected_index += 1
    return True, previous_hash

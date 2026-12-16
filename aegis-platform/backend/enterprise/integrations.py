from __future__ import annotations

import ipaddress
import os
import re
import socket
import time
from typing import Any
from urllib.parse import urlparse

import requests
from django.conf import settings
from django.utils import timezone

from .models import ExternalIntegration, SBOMArtifact, SBOMComponent
from .services import fetch_intel


# Environment variables that must never be exposed to integrations, even if the
# allowlist is misconfigured. This is a defense-in-depth layer.
_BLOCKED_SECRET_NAMES = frozenset({
    'SECRET_KEY', 'JWT_SECRET_KEY', 'DATABASE_URL', 'REDIS_URL',
    'CELERY_BROKER_URL', 'CELERY_RESULT_BACKEND', 'EMAIL_HOST_PASSWORD',
    'CREDENTIAL_VAULT_KEYS', 'CREDENTIAL_FINGERPRINT_KEY', 'SENTRY_DSN',
    'AUTH_BRUTE_FORCE_THRESHOLD', 'AUTH_BRUTE_FORCE_WINDOW_SECONDS',
})

_SECRET_REF_PATTERN = re.compile(r'^[A-Z][A-Z0-9_]*$')


def _validate_secret_reference(ref: str) -> str:
    """Validate a reference without reading its environment value.

    Keeping this check separate lets API validation fail before an unusable
    integration is persisted, while delivery remains fail-closed.
    """
    if not ref:
        return ''
    ref = ref.strip()
    if not _SECRET_REF_PATTERN.match(ref):
        raise ValueError(f'Integration secret reference has invalid format: {ref}')

    upper_ref = ref.upper()
    if upper_ref in _BLOCKED_SECRET_NAMES:
        raise ValueError(f'Integration secret reference is blocked: {ref}')

    allowlist_raw = getattr(settings, 'INTEGRATION_SECRET_ALLOWLIST', '')
    allowed = {name.strip().upper() for name in allowlist_raw.split(',') if name.strip()}
    if not allowed:
        raise ValueError(
            'INTEGRATION_SECRET_ALLOWLIST is not configured; integration secrets are disabled.'
        )
    if upper_ref not in allowed:
        raise ValueError(f'Integration secret reference is not in allowlist: {ref}')
    return ref


def _secret(ref: str) -> str:
    """Resolve an integration secret reference from a governed allowlist."""
    try:
        ref = _validate_secret_reference(ref)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    if not ref:
        return ''
    value = os.getenv(ref)
    if not value:
        raise RuntimeError(f'Integration secret environment variable is not configured: {ref}')
    return value


def _is_blocked_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check whether an IP address is in a disallowed range."""
    if getattr(settings, 'INTEGRATION_URL_ALLOW_PRIVATE', False):
        return False
    if addr.is_loopback or addr.is_private or addr.is_link_local or addr.is_multicast or addr.is_reserved:
        return True
    # Explicit metadata endpoint block (AWS, GCP, Azure metadata)
    if addr in ipaddress.ip_network('169.254.169.254/32'):
        return True
    return False


def _validate_integration_url(url: str) -> None:
    """Validate that an integration URL is safe to send to.

    - Only ``https`` is allowed unless ``INTEGRATION_URL_ALLOW_HTTP`` is set.
    - Loopback, private, link-local, multicast, reserved, and metadata IPs are
      blocked unless ``INTEGRATION_URL_ALLOW_PRIVATE`` is set.
    - Userinfo, query strings, and fragments are rejected.
    - Hostnames are resolved via DNS and every returned address is checked.
    - Redirects are disabled at request time.

    .. note::
       DNS rebinding can in theory bypass hostname checks because the actual
       resolution happens at request time. There is a TOCTOU window between
       validation and the HTTP POST. For strong guarantees against DNS
       rebinding, use a dedicated egress proxy with fixed allowlists.
    """
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.hostname:
        raise ValueError('URL must have a valid scheme and hostname')

    allowed_schemes = {'https'}
    if getattr(settings, 'INTEGRATION_URL_ALLOW_HTTP', False):
        allowed_schemes.add('http')
    if parsed.scheme not in allowed_schemes:
        raise ValueError(f'URL scheme not allowed: {parsed.scheme}')

    # Reject credentials embedded in the URL
    if parsed.username is not None or parsed.password is not None:
        raise ValueError('URL must not contain userinfo (username:password)')

    # Reject query strings and fragments — integration base URLs must be clean
    if parsed.query or parsed.fragment:
        raise ValueError('URL must not contain query strings or fragments')

    hostname = parsed.hostname.lower()
    allow_private = getattr(settings, 'INTEGRATION_URL_ALLOW_PRIVATE', False)

    # Block literal loopback / shorthand names unless private transport was
    # explicitly enabled for a controlled integration or test environment.
    _BLOCKED_LITERALS = {'localhost', '127.0.0.1', '::1', '0.0.0.0', '[::1]'}
    if not allow_private and hostname in _BLOCKED_LITERALS:
        raise ValueError(f'Hostname is blocked: {hostname}')

    # IP-based checks (direct IP literals)
    try:
        addr = ipaddress.ip_address(hostname)
        if _is_blocked_ip(addr):
            raise ValueError(f'IP address is blocked: {hostname}')
    except ValueError as exc:
        # If the error is from our explicit raise, re-raise it.
        if 'is blocked' in str(exc):
            raise
        # Otherwise hostname is not an IP — continue to DNS and name checks.
        pass

    # Block internal-looking hostnames (best-effort before DNS) under the
    # same explicit private-transport policy used for direct IP literals.
    if not allow_private and (hostname.endswith('.internal') or hostname.endswith('.local')):
        raise ValueError(f'Hostname is blocked: {hostname}')
    if not allow_private and hostname in {'metadata.google.internal', 'metadata', 'metadata.google.internal.'}:
        raise ValueError(f'Hostname is blocked: {hostname}')

    # Resolve hostname and validate every returned IP address.
    # This catches DNS names that resolve to private/loopback/metadata.
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f'Could not resolve hostname: {hostname}') from exc

    if not infos:
        raise ValueError(f'Could not resolve hostname to any address: {hostname}')

    for info in infos:
        family, _, _, _, sockaddr = info
        resolved_ip = sockaddr[0]
        try:
            addr = ipaddress.ip_address(resolved_ip)
            if _is_blocked_ip(addr):
                raise ValueError(
                    f'Hostname {hostname} resolved to blocked IP: {resolved_ip}'
                )
        except ValueError as exc:
            if 'blocked IP' in str(exc):
                raise
            # Non-IP sockaddr is unexpected; skip.
            pass


def send_integration(integration: ExternalIntegration, event: dict[str, Any]) -> dict[str, Any]:
    if not integration.enabled:
        return {'status': 'disabled'}
    url = integration.base_url.rstrip('/')
    _validate_integration_url(url)
    headers={'Content-Type':'application/json'}
    secret = _secret(integration.secret_ref) if integration.secret_ref else ''
    if integration.kind == ExternalIntegration.Kind.SPLUNK:
        url = url if url.endswith('/services/collector/event') else url + '/services/collector/event'
        headers['Authorization'] = f'Splunk {secret}'
        body={'event':event,'time':time.time(),'sourcetype':integration.config.get('sourcetype','aegisscan')}
    elif integration.kind == ExternalIntegration.Kind.ELASTIC:
        index=integration.config.get('index','aegisscan-events')
        url=url + f'/{index}/_doc'
        if secret: headers['Authorization']=f'ApiKey {secret}'
        body=event
    elif integration.kind == ExternalIntegration.Kind.SENTINEL:
        ingest_path=str(integration.config.get('ingest_path') or '').strip()
        if not ingest_path: raise ValueError('Microsoft Sentinel integration requires config.ingest_path')
        url=url + ('/' if not ingest_path.startswith('/') else '') + ingest_path
        if secret: headers['Authorization']=f'Bearer {secret}'
        body=[event]
    elif integration.kind == ExternalIntegration.Kind.QRADAR:
        ingest_path=str(integration.config.get('ingest_path') or '').strip()
        if not ingest_path: raise ValueError('IBM QRadar integration requires config.ingest_path')
        url=url + ('/' if not ingest_path.startswith('/') else '') + ingest_path
        if secret: headers['SEC']=secret
        body=event
    elif integration.kind == ExternalIntegration.Kind.SOAR_WEBHOOK:
        body=event
        if secret: headers['Authorization']=f'Bearer {secret}'
    elif integration.kind in {ExternalIntegration.Kind.GITHUB,ExternalIntegration.Kind.GITLAB,ExternalIntegration.Kind.BITBUCKET,ExternalIntegration.Kind.ECR,ExternalIntegration.Kind.GCR,ExternalIntegration.Kind.ACR,ExternalIntegration.Kind.HARBOR,ExternalIntegration.Kind.GHCR}:
        raise ValueError('Repository and registry connectors use synchronization, not event delivery')
    elif integration.kind == ExternalIntegration.Kind.SLACK:
        body={'text': integration.config.get('text_prefix','AegisScan') + ': ' + event.get('type','event'), 'attachments':[{'text': event}]}
        if secret: headers['Authorization']=f'Bearer {secret}'
    elif integration.kind == ExternalIntegration.Kind.TEAMS:
        body={'@type':'MessageCard','@context':'https://schema.org/extensions','summary':event.get('type','AegisScan event'),'themeColor':'0078D4','sections':[{'facts':[{'name':k,'value':str(v)} for k,v in event.items()]}]}
    else:
        body=event
        if secret: headers['Authorization']=f'Bearer {secret}'
    # Disable redirects to prevent open-redirect / SSRF amplification.
    response=requests.post(url,json=body,headers=headers,timeout=20,allow_redirects=False)
    response.raise_for_status()
    return {'status':'sent','http_status':response.status_code}


def ingest_sbom(project, organization, source: str, source_ref: str, document: dict[str,Any], user_id: str):
    fmt='cyclonedx' if 'components' in document and ('bomFormat' in document or 'specVersion' in document) else 'spdx' if 'packages' in document or 'spdxVersion' in document else 'unknown'
    if fmt=='unknown': raise ValueError('Unsupported SBOM format; expected CycloneDX or SPDX JSON')
    import json, hashlib
    raw=json.dumps(document,sort_keys=True,separators=(',',':')).encode()
    artifact=SBOMArtifact.objects.create(organization=organization,project=project,source=source,source_ref=source_ref,format=fmt,sha256=hashlib.sha256(raw).hexdigest(),component_count=0,document=document,created_by_id=user_id)
    rows=document.get('components',[]) if fmt=='cyclonedx' else document.get('packages',[])
    for row in rows:
        if not isinstance(row,dict): continue
        name=str(row.get('name') or '').strip()
        version=str(row.get('version') or row.get('versionInfo') or '').strip()
        if not name: continue
        ecosystem=str(row.get('type') or row.get('supplier') or '').strip()
        purl=str(row.get('purl') or row.get('externalRefs', [{}])[0].get('referenceLocator') if isinstance(row.get('externalRefs'),list) and row.get('externalRefs') else '').strip()
        licenses=row.get('licenses',[]) if isinstance(row.get('licenses'),list) else []
        hashes=row.get('hashes',[]) if isinstance(row.get('hashes'),list) else []
        comp=SBOMComponent.objects.create(artifact=artifact,name=name,version=version,ecosystem=ecosystem,purl=purl,licenses=licenses if licenses else [],hashes=hashes)
        try:
            payload=fetch_intel('osv',f'{name}@{version}',package={'name':name,'ecosystem':ecosystem or 'PyPI'})
            ids=[str(v.get('id')) for v in payload.get('vulns',[]) if isinstance(v,dict) and v.get('id')] if isinstance(payload,dict) else []
            comp.vulnerabilities=ids; comp.save(update_fields=['vulnerabilities'])
        except Exception:
            # SBOM ingestion is durable even when enrichment is temporarily unavailable.
            comp.vulnerabilities=[]
    artifact.component_count=artifact.components.count(); artifact.save(update_fields=['component_count'])
    return artifact

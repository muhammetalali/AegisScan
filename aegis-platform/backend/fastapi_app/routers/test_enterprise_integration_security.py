"""Security-hardening tests for enterprise integration endpoints.

Covers:
- Canary env var leakage rejection
- Viewer / unauthorized role rejection
- Internal URL / private IP / metadata blocking
- Redirect disablement (allow_redirects=False)
"""

from __future__ import annotations

import socket
from unittest.mock import patch

import pytest
from asgiref.sync import async_to_sync
from django.test import override_settings
from fastapi.testclient import TestClient

from django_project.projects.models import Project, ProjectMembership
from django_project.users.models import User, UserRole
from enterprise.models import ExternalIntegration, Organization, OrganizationMembership, TenantProject
from fastapi_app.core.dependencies import get_current_user as core_get_current_user
from fastapi_app.main import app
from fastapi_app.routers.enterprise_extra import get_current_user as extra_get_current_user

pytestmark = pytest.mark.django_db(transaction=True)


@pytest.fixture(autouse=True)
def _stub_external_dns(monkeypatch):
    """Keep URL-validation unit tests offline; individual tests may override it."""
    monkeypatch.setattr(
        'enterprise.integrations.socket.getaddrinfo',
        lambda host, port, *args, **kwargs: [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('8.8.8.8', port))],
    )


def _auth(user):
    identity = lambda: {'user_id': str(user.id)}
    app.dependency_overrides[core_get_current_user] = identity
    app.dependency_overrides[extra_get_current_user] = identity


def _clear_auth():
    app.dependency_overrides.pop(core_get_current_user, None)
    app.dependency_overrides.pop(extra_get_current_user, None)


def _tenant(user_role=UserRole.ADMIN):
    user = User.objects.create_user(
        email='integration-security@example.invalid',
        password='Strong-Test-Password-123!',
        role=user_role,
    )
    project = Project.objects.create(name='Integration Security', slug='integration-security', owner=user)
    organization = Organization.objects.create(name='Security Org', slug='security-org', owner=user)
    TenantProject.objects.create(organization=organization, project=project)
    org_role = OrganizationMembership.Role.OWNER if user_role in {UserRole.ADMIN, UserRole.SUPER_ADMIN} else OrganizationMembership.Role.VIEWER
    OrganizationMembership.objects.create(organization=organization, user=user, role=org_role, is_active=True)
    if user_role != UserRole.ADMIN:
        # Ensure a membership row exists so the role is explicit
        ProjectMembership.objects.create(project=project, user=user, role=ProjectMembership.Role.MEMBER)
    return user, project, organization


# ──────────────────────────────────────────────────────────────
# 1. Secret allowlist / canary env leakage
# ──────────────────────────────────────────────────────────────

@override_settings(INTEGRATION_SECRET_ALLOWLIST='ALLOWED_SECRET')
def test_create_integration_rejects_blocked_secret_ref(monkeypatch):
    user, project, organization = _tenant()
    monkeypatch.setenv('SECRET_KEY', 'canary-secret-key')
    monkeypatch.setenv('ALLOWED_SECRET', 'allowed-value')
    _auth(user)
    try:
        client = TestClient(app)
        # Blocked: SECRET_KEY is in the hard-coded deny list
        blocked = client.post('/api/v1/enterprise/integrations', json={
            'project_id': str(project.id),
            'kind': 'slack',
            'name': 'Leaky',
            'base_url': 'https://hooks.slack.com/services/test',
            'secret_ref': 'SECRET_KEY',
        })
        assert blocked.status_code == 422
        assert 'secret_ref' in blocked.text.lower() or 'blocked' in blocked.text.lower()

        # Allowed: explicitly listed in allowlist
        allowed = client.post('/api/v1/enterprise/integrations', json={
            'project_id': str(project.id),
            'kind': 'slack',
            'name': 'OK',
            'base_url': 'https://hooks.slack.com/services/test',
            'secret_ref': 'ALLOWED_SECRET',
        })
        assert allowed.status_code == 201, allowed.text
    finally:
        _clear_auth()


@pytest.mark.parametrize('allowlist', ['', 'OTHER_SECRET'])
def test_create_integration_rejects_secret_outside_allowlist(allowlist):
    user, project, _ = _tenant()
    _auth(user)
    try:
        with override_settings(INTEGRATION_SECRET_ALLOWLIST=allowlist):
            response = TestClient(app).post('/api/v1/enterprise/integrations', json={
                'project_id': str(project.id),
                'kind': 'slack',
                'name': 'Unusable secret',
                'base_url': 'https://hooks.slack.com/services/test',
                'secret_ref': 'SOME_TOKEN',
            })
        assert response.status_code == 422, response.text
        assert 'allowlist' in response.text.lower()
        assert ExternalIntegration.objects.filter(name='Unusable secret').count() == 0
    finally:
        _clear_auth()


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_rejects_missing_allowlist(monkeypatch):
    """Fail-closed: no allowlist configured means no secret can be read."""
    user, _, organization = _tenant()
    monkeypatch.setenv('SOME_TOKEN', 'some-value')
    integration = ExternalIntegration.objects.create(
        organization=organization,
        kind=ExternalIntegration.Kind.SLACK,
        name='FailClosed',
        base_url='https://hooks.slack.com/services/test',
        secret_ref='SOME_TOKEN',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(RuntimeError, match='INTEGRATION_SECRET_ALLOWLIST is not configured'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='CANARY_TOKEN')
def test_send_integration_rejects_canary_env_var(monkeypatch):
    """Reading a canary env var that looks sensitive must be blocked."""
    user, _, organization = _tenant()
    monkeypatch.setenv('JWT_SECRET_KEY', 'canary-jwt-value')
    monkeypatch.setenv('CANARY_TOKEN', 'safe-value')
    integration = ExternalIntegration.objects.create(
        organization=organization,
        kind=ExternalIntegration.Kind.SLACK,
        name='Canary',
        base_url='https://hooks.slack.com/services/test',
        secret_ref='JWT_SECRET_KEY',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(RuntimeError, match='blocked'):
        send_integration(integration, {'type': 'test'})

    # Sanity: allowed ref works
    integration2 = ExternalIntegration.objects.create(
        organization=organization,
        kind=ExternalIntegration.Kind.SLACK,
        name='Allowed',
        base_url='https://hooks.slack.com/services/test',
        secret_ref='CANARY_TOKEN',
        created_by=user,
    )
    # We still need to mock requests.post to avoid real network
    monkeypatch.setattr(
        'enterprise.integrations.requests.post',
        lambda *args, **kwargs: type('R', (), {'status_code': 200, 'raise_for_status': lambda s: None})(),
    )
    assert send_integration(integration2, {'type': 'test'})['status'] == 'sent'


# ──────────────────────────────────────────────────────────────
# 2. Viewer / unauthorized role rejection
# ──────────────────────────────────────────────────────────────

def test_viewer_cannot_create_integration():
    # Owner creates the project; viewer is a separate user with viewer membership
    owner, project, organization = _tenant(user_role=UserRole.ADMIN)
    viewer = User.objects.create_user(
        email='viewer-only@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.VIEWER,
    )
    OrganizationMembership.objects.create(organization=organization, user=viewer, role=OrganizationMembership.Role.VIEWER, is_active=True)
    ProjectMembership.objects.create(project=project, user=viewer, role=ProjectMembership.Role.VIEWER)
    _auth(viewer)
    try:
        client = TestClient(app)
        resp = client.post('/api/v1/enterprise/integrations', json={
            'project_id': str(project.id),
            'kind': 'slack',
            'name': 'Viewer Attempt',
            'base_url': 'https://hooks.slack.com/services/test',
            'secret_ref': '',
        })
        assert resp.status_code == 403
        assert 'admin or owner' in resp.json()['detail'].lower()
    finally:
        _clear_auth()


def test_viewer_cannot_test_integration():
    owner, project, organization = _tenant(user_role=UserRole.ADMIN)
    viewer = User.objects.create_user(
        email='viewer-test@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.VIEWER,
    )
    OrganizationMembership.objects.create(organization=organization, user=viewer, role=OrganizationMembership.Role.VIEWER, is_active=True)
    ProjectMembership.objects.create(project=project, user=viewer, role=ProjectMembership.Role.VIEWER)
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Testable', base_url='https://hooks.slack.com/services/test',
        created_by=owner,
    )
    _auth(viewer)
    try:
        client = TestClient(app)
        resp = client.post(f'/api/v1/enterprise/integrations/{integration.id}/test', json={'type': 'probe'})
        assert resp.status_code == 403
        assert 'admin or owner' in resp.json()['detail'].lower()
    finally:
        _clear_auth()


def test_viewer_cannot_run_acceptance_test():
    owner, project, organization = _tenant(user_role=UserRole.ADMIN)
    viewer = User.objects.create_user(
        email='viewer-accept@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.VIEWER,
    )
    OrganizationMembership.objects.create(organization=organization, user=viewer, role=OrganizationMembership.Role.VIEWER, is_active=True)
    ProjectMembership.objects.create(project=project, user=viewer, role=ProjectMembership.Role.VIEWER)
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Acceptable', base_url='https://hooks.slack.com/services/test',
        enabled=True, created_by=owner,
    )
    _auth(viewer)
    try:
        client = TestClient(app)
        resp = client.post(f'/api/v1/enterprise/integrations/{integration.id}/acceptance-test', json={
            'project_id': str(project.id),
            'event': {},
        })
        assert resp.status_code == 403
        assert 'admin or owner' in resp.json()['detail'].lower()
    finally:
        _clear_auth()


def test_admin_can_create_integration(monkeypatch):
    user, project, organization = _tenant(user_role=UserRole.ADMIN)
    ProjectMembership.objects.create(project=project, user=user, role=ProjectMembership.Role.ADMIN)
    monkeypatch.setenv('ADMIN_TOKEN', 'admin-token-value')
    _auth(user)
    try:
        client = TestClient(app)
        with override_settings(INTEGRATION_SECRET_ALLOWLIST='ADMIN_TOKEN'):
            resp = client.post('/api/v1/enterprise/integrations', json={
                'project_id': str(project.id),
                'kind': 'slack',
                'name': 'Admin Integration',
                'base_url': 'https://hooks.slack.com/services/test',
                'secret_ref': 'ADMIN_TOKEN',
            })
        assert resp.status_code == 201, resp.text
    finally:
        _clear_auth()


# ──────────────────────────────────────────────────────────────
# 3. Internal URL / private IP / metadata blocking
# ──────────────────────────────────────────────────────────────

def test_organization_owner_without_membership_can_manage_unlinked_integration():
    owner = User.objects.create_user(
        email='unlinked-org-owner@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.ADMIN,
    )
    organization = Organization.objects.create(
        name='Unlinked owner org', slug='unlinked-owner-org', owner=owner,
    )
    from fastapi_app.routers.enterprise_extra import _require_org_admin
    async_to_sync(_require_org_admin)(organization.id, str(owner.id))


@pytest.mark.parametrize('primary_owner', [False, True])
def test_inactive_organization_rejects_owner_even_with_primary_override(monkeypatch, primary_owner):
    from fastapi import HTTPException
    from fastapi_app.routers.enterprise_extra import _require_org_admin

    owner = User.objects.create_user(
        email=f'inactive-org-owner-{primary_owner}@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.ADMIN,
    )
    organization = Organization.objects.create(
        name='Inactive owner org', slug=f'inactive-owner-org-{primary_owner}',
        owner=owner, is_active=False,
    )
    monkeypatch.setattr(
        'fastapi_app.routers.enterprise_extra.is_primary_company_owner',
        lambda user_id: primary_owner,
    )
    with pytest.raises(HTTPException) as exc_info:
        async_to_sync(_require_org_admin)(organization.id, str(owner.id))
    assert exc_info.value.status_code == 403
    assert 'active organization' in exc_info.value.detail.lower()


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_blocks_loopback_url():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Loopback', base_url='https://127.0.0.1:8080/webhook',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='blocked'):
        send_integration(integration, {'type': 'test'})


@override_settings(
    INTEGRATION_SECRET_ALLOWLIST='',
    INTEGRATION_URL_ALLOW_HTTP=True,
    INTEGRATION_URL_ALLOW_PRIVATE=True,
)
def test_send_integration_allows_explicit_loopback_test_endpoint():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization,
        kind=ExternalIntegration.Kind.SLACK,
        name='Explicit loopback test endpoint',
        base_url='http://127.0.0.1:8080/webhook',
        created_by=user,
    )
    from enterprise.integrations import send_integration

    with patch('enterprise.integrations.requests.post') as post:
        post.return_value.status_code = 200
        post.return_value.raise_for_status.return_value = None
        result = send_integration(integration, {'type': 'test'})

    assert result == {'status': 'sent', 'http_status': 200}
    assert post.call_args.kwargs['allow_redirects'] is False
    assert post.call_args.kwargs['timeout'] == 20


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_blocks_private_ip_url():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Private', base_url='https://10.0.0.1/webhook',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='blocked'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_blocks_metadata_ip():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Metadata', base_url='https://169.254.169.254/latest/meta-data/',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='blocked'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_blocks_internal_hostname():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Internal', base_url='https://metadata.google.internal/',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='blocked'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_rejects_empty_dns_result(monkeypatch):
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='NoAddress', base_url='https://no-address.example.com/',
        created_by=user,
    )
    monkeypatch.setattr('enterprise.integrations.socket.getaddrinfo', lambda *args, **kwargs: [])
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='any address'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_allows_safe_external_url(monkeypatch):
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Safe', base_url='https://hooks.slack.com/services/T000/B000/XXXX',
        created_by=user,
    )
    monkeypatch.setattr(
        'enterprise.integrations.requests.post',
        lambda *args, **kwargs: type('R', (), {'status_code': 200, 'raise_for_status': lambda s: None})(),
    )
    from enterprise.integrations import send_integration
    assert send_integration(integration, {'type': 'test'})['status'] == 'sent'


def test_create_integration_rejects_internal_url():
    user, project, organization = _tenant(user_role=UserRole.ADMIN)
    ProjectMembership.objects.create(project=project, user=user, role=ProjectMembership.Role.ADMIN)
    _auth(user)
    try:
        client = TestClient(app)
        resp = client.post('/api/v1/enterprise/integrations', json={
            'project_id': str(project.id),
            'kind': 'slack',
            'name': 'Bad URL',
            'base_url': 'https://192.168.1.1/webhook',
            'secret_ref': '',
        })
        assert resp.status_code == 422
        assert 'blocked' in resp.text.lower() or 'ip address is blocked' in resp.text.lower()
    finally:
        _clear_auth()


# ──────────────────────────────────────────────────────────────
# 4. Redirect disablement
# ──────────────────────────────────────────────────────────────

@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_disables_redirects(monkeypatch):
    """requests.post must be called with allow_redirects=False."""
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='RedirectProbe', base_url='https://example.com/webhook',
        created_by=user,
    )
    captured = {}
    def capture_post(url, **kwargs):
        captured['allow_redirects'] = kwargs.get('allow_redirects')
        return type('R', (), {'status_code': 200, 'raise_for_status': lambda s: None})()
    monkeypatch.setattr('enterprise.integrations.requests.post', capture_post)
    from enterprise.integrations import send_integration
    send_integration(integration, {'type': 'test'})
    assert captured.get('allow_redirects') is False


# ──────────────────────────────────────────────────────────────
# 5. URL userinfo / query / fragment rejection
# ──────────────────────────────────────────────────────────────

@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_rejects_url_with_userinfo():
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Userinfo', base_url='https://user:pass@example.com/webhook',
        created_by=user,
    )
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='userinfo'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_rejects_url_with_query_or_fragment():
    user, _, organization = _tenant()
    from enterprise.integrations import send_integration
    for bad_url in [
        'https://example.com/webhook?token=secret',
        'https://example.com/webhook#anchor',
    ]:
        integration = ExternalIntegration.objects.create(
            organization=organization, kind=ExternalIntegration.Kind.SLACK,
            name='QueryFrag', base_url=bad_url, created_by=user,
        )
        with pytest.raises(ValueError, match='query strings or fragments'):
            send_integration(integration, {'type': 'test'})


# ──────────────────────────────────────────────────────────────
# 6. DNS resolution blocks private IPs
# ──────────────────────────────────────────────────────────────

@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_blocks_dns_resolved_private_ip(monkeypatch):
    """A public-looking hostname that resolves to a private IP must be blocked."""
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='DNSRebind', base_url='https://friendly.example.com/webhook',
        created_by=user,
    )
    def fake_getaddrinfo(host, port, *args, **kwargs):
        # Simulate DNS resolving to a private IP
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('10.0.0.5', port))]
    monkeypatch.setattr('enterprise.integrations.socket.getaddrinfo', fake_getaddrinfo)
    from enterprise.integrations import send_integration
    with pytest.raises(ValueError, match='resolved to blocked IP'):
        send_integration(integration, {'type': 'test'})


@override_settings(INTEGRATION_SECRET_ALLOWLIST='')
def test_send_integration_allows_dns_resolved_safe_ip(monkeypatch):
    """A public hostname resolving to a public IP is allowed."""
    user, _, organization = _tenant()
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='DNSSafe', base_url='https://safe.example.com/webhook',
        created_by=user,
    )
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('8.8.8.8', port))]
    monkeypatch.setattr('enterprise.integrations.socket.getaddrinfo', fake_getaddrinfo)
    monkeypatch.setattr(
        'enterprise.integrations.requests.post',
        lambda *args, **kwargs: type('R', (), {'status_code': 200, 'raise_for_status': lambda s: None})(),
    )
    from enterprise.integrations import send_integration
    assert send_integration(integration, {'type': 'test'})['status'] == 'sent'


# ──────────────────────────────────────────────────────────────
# 7. test_integration fail-closed when no TenantProject link
# ──────────────────────────────────────────────────────────────

def test_test_integration_rejects_viewer_when_no_project_link():
    """If the integration's org has no project link, viewer must still be rejected."""
    owner = User.objects.create_user(
        email='org-owner@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.ADMIN,
    )
    organization = Organization.objects.create(name='Unlinked Org', slug='unlinked-org', owner=owner)
    OrganizationMembership.objects.create(organization=organization, user=owner, role=OrganizationMembership.Role.OWNER, is_active=True)
    # No TenantProject created — org has no project link
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Unlinked', base_url='https://hooks.slack.com/services/test',
        created_by=owner,
    )
    viewer = User.objects.create_user(
        email='viewer-unlinked@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.VIEWER,
    )
    OrganizationMembership.objects.create(organization=organization, user=viewer, role=OrganizationMembership.Role.VIEWER, is_active=True)
    _auth(viewer)
    try:
        client = TestClient(app)
        resp = client.post(f'/api/v1/enterprise/integrations/{integration.id}/test', json={'type': 'probe'})
        assert resp.status_code == 403
        assert 'admin or owner' in resp.json()['detail'].lower()
    finally:
        _clear_auth()



def test_viewer_cannot_sync_integration():
    owner, project, organization = _tenant(user_role=UserRole.ADMIN)
    viewer = User.objects.create_user(
        email='viewer-sync@example.invalid',
        password='Strong-Test-Password-123!',
        role=UserRole.VIEWER,
    )
    OrganizationMembership.objects.create(
        organization=organization, user=viewer,
        role=OrganizationMembership.Role.VIEWER, is_active=True,
    )
    ProjectMembership.objects.create(
        project=project, user=viewer, role=ProjectMembership.Role.VIEWER,
    )
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.GITHUB,
        name='Viewer sync attempt', base_url='https://example.com/webhook',
        enabled=True, created_by=owner,
    )
    _auth(viewer)
    try:
        response = TestClient(app).post(
            f'/api/v1/enterprise/integrations/{integration.id}/sync?project_id={project.id}',
        )
        assert response.status_code == 403, response.text
        assert 'admin or owner' in response.json()['detail'].lower()
    finally:
        _clear_auth()


def test_inactive_linked_organization_cannot_test_integration():
    owner, project, organization = _tenant(user_role=UserRole.ADMIN)
    integration = ExternalIntegration.objects.create(
        organization=organization, kind=ExternalIntegration.Kind.SLACK,
        name='Inactive linked org', base_url='https://example.com/webhook',
        created_by=owner,
    )
    organization.is_active = False
    organization.save(update_fields=['is_active'])
    _auth(owner)
    try:
        response = TestClient(app).post(
            f'/api/v1/enterprise/integrations/{integration.id}/test',
            json={'type': 'probe'},
        )
        assert response.status_code == 404, response.text
    finally:
        _clear_auth()

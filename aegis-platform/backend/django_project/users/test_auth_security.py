import pytest
from django.test import Client

from django_project.users.models import User
from django_project.users.models import LoginAttempt
from django_project.audit.models import AuditLog
from django_project.audit.services import verify_audit_chain


@pytest.mark.django_db
def test_csrf_endpoint_sets_token_cookie():
    client = Client(enforce_csrf_checks=True)
    response = client.get('/api/v1/auth/csrf/')

    assert response.status_code == 200
    assert response.json()['csrfToken']
    assert 'csrftoken' in response.cookies


@pytest.mark.django_db
def test_login_rejects_missing_csrf_token():
    User.objects.create_user(
        email='csrf-test@example.invalid',
        password='Strong-Test-Password-123!',
        first_name='CSRF',
        last_name='Test',
    )
    client = Client(enforce_csrf_checks=True)

    response = client.post(
        '/api/v1/auth/login/',
        {'email': 'csrf-test@example.invalid', 'password': 'Strong-Test-Password-123!'},
    )

    assert response.status_code == 403
    assert 'aegis_access' not in response.cookies
    assert 'aegis_refresh' not in response.cookies


@pytest.mark.django_db
def test_login_accepts_csrf_token_and_sets_httponly_jwt_cookies(settings):
    User.objects.create_user(
        email='csrf-success@example.invalid',
        password='Strong-Test-Password-123!',
        first_name='CSRF',
        last_name='Success',
    )
    client = Client(enforce_csrf_checks=True)
    csrf_response = client.get('/api/v1/auth/csrf/')
    csrf_token = csrf_response.json()['csrfToken']

    response = client.post(
        '/api/v1/auth/login/',
        {'email': 'csrf-success@example.invalid', 'password': 'Strong-Test-Password-123!'},
        HTTP_X_CSRFTOKEN=csrf_token,
    )

    assert response.status_code == 200
    assert response.json()['authenticated'] is True
    assert response.cookies['aegis_access']['httponly'] is True
    assert response.cookies['aegis_refresh']['httponly'] is True
    assert response.cookies['aegis_access']['samesite'].lower() == 'lax'
    assert response.cookies['aegis_refresh']['samesite'].lower() == 'lax'
    assert bool(response.cookies['aegis_access']['secure']) == settings.AUTH_COOKIE_SECURE
    assert bool(response.cookies['aegis_refresh']['secure']) == settings.AUTH_COOKIE_SECURE
    attempt = LoginAttempt.objects.get(email='csrf-success@example.invalid')
    assert attempt.success is True
    audit = AuditLog.objects.get(action=AuditLog.Action.LOGIN)
    assert audit.user_id is not None
    assert audit.metadata['attempted_email'] == 'csrf-success@example.invalid'
    assert audit.metadata['actor_id_snapshot'] == str(audit.user_id)
    assert len(audit.entry_hash) == 64
    assert verify_audit_chain()[0] is True


@pytest.mark.django_db
def test_failed_login_persists_semantic_attempt_and_hash_linked_audit():
    User.objects.create_user(
        email='failed-login@example.invalid',
        password='Strong-Test-Password-123!',
        first_name='Failed',
        last_name='Login',
    )
    client = Client(enforce_csrf_checks=True)
    csrf_token = client.get('/api/v1/auth/csrf/').json()['csrfToken']

    response = client.post(
        '/api/v1/auth/login/',
        {'email': 'failed-login@example.invalid', 'password': 'Wrong-Password-123!'},
        HTTP_X_CSRFTOKEN=csrf_token,
        HTTP_X_REAL_IP='203.0.113.9',
        HTTP_X_FORWARDED_FOR='198.51.100.7, invalid-hop',
    )

    assert response.status_code == 401
    attempt = LoginAttempt.objects.get(email='failed-login@example.invalid')
    assert attempt.success is False
    assert str(attempt.ip_address) == '203.0.113.9'
    audit = AuditLog.objects.get(action=AuditLog.Action.LOGIN_FAILED)
    assert audit.result == AuditLog.Result.FAILURE
    assert audit.user_id is None
    assert audit.ip_address == '203.0.113.9'
    assert 'Wrong-Password' not in str(audit.metadata)
    assert 'Wrong-Password' not in audit.error_message
    assert verify_audit_chain()[0] is True


@pytest.mark.django_db
def test_login_accepts_configured_reverse_proxy_origin(settings):
    settings.ALLOWED_HOSTS = ['nginx']
    settings.CSRF_TRUSTED_ORIGINS = ['http://nginx']
    User.objects.create_user(
        email='csrf-proxy@example.invalid',
        password='Strong-Test-Password-123!',
        first_name='CSRF',
        last_name='Proxy',
    )
    client = Client(enforce_csrf_checks=True)
    csrf_response = client.get('/api/v1/auth/csrf/', HTTP_HOST='nginx')
    csrf_token = csrf_response.json()['csrfToken']

    response = client.post(
        '/api/v1/auth/login/',
        {'email': 'csrf-proxy@example.invalid', 'password': 'Strong-Test-Password-123!'},
        HTTP_HOST='nginx',
        HTTP_ORIGIN='http://nginx',
        HTTP_X_CSRFTOKEN=csrf_token,
    )

    assert response.status_code == 200
    assert response.json()['authenticated'] is True


@pytest.mark.django_db
def test_refresh_rejects_missing_csrf_token():
    client = Client(enforce_csrf_checks=True)
    csrf_response = client.get('/api/v1/auth/csrf/')
    csrf_token = csrf_response.json()['csrfToken']

    # A refresh cookie without the matching CSRF header must not be accepted.
    client.cookies['aegis_refresh'] = 'not-a-real-refresh-token'
    response = client.post('/api/v1/auth/refresh/')

    assert response.status_code == 403
    assert csrf_token


@pytest.mark.django_db
def test_authenticated_user_can_self_deactivate_with_current_password():
    password = 'Strong-Test-Password-123!'
    user = User.objects.create_user(
        email='self-deactivate@example.invalid',
        password=password,
        first_name='Self',
        last_name='Deactivate',
    )
    client = Client(enforce_csrf_checks=True)
    csrf_token = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    login = client.post(
        '/api/v1/auth/login/',
        {'email': user.email, 'password': password},
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert login.status_code == 200

    # Simulate a second device refresh credential; it must be revoked as well.
    from rest_framework_simplejwt.tokens import RefreshToken
    from rest_framework_simplejwt.token_blacklist.models import (
        BlacklistedToken, OutstandingToken,
    )
    other_device_token = RefreshToken.for_user(user)
    previous_refresh = OutstandingToken.objects.get(jti=other_device_token['jti'])
    assert not BlacklistedToken.objects.filter(token=previous_refresh).exists()

    csrf_token = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    response = client.post(
        '/api/v1/auth/deactivate-self/',
        {'password': password},
        HTTP_X_CSRFTOKEN=csrf_token,
    )

    assert response.status_code == 200
    assert response.json()['deactivated'] is True
    assert BlacklistedToken.objects.filter(token=previous_refresh).exists()
    assert not OutstandingToken.objects.filter(
        user=user, blacklistedtoken__isnull=True,
    ).exists()
    user.refresh_from_db()
    assert user.is_active is False
    audit = AuditLog.objects.get(action=AuditLog.Action.USER_UPDATE, user=user)
    assert audit.metadata['event'] == 'self_deactivation'
    assert audit.changes['is_active'] == {'from': True, 'to': False}
    assert verify_audit_chain()[0] is True


@pytest.mark.django_db
def test_self_deactivation_rejects_wrong_password():
    password = 'Strong-Test-Password-123!'
    user = User.objects.create_user(
        email='self-deactivate-wrong@example.invalid',
        password=password,
        first_name='Self',
        last_name='Reject',
    )
    client = Client(enforce_csrf_checks=True)
    csrf_token = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    login = client.post(
        '/api/v1/auth/login/',
        {'email': user.email, 'password': password},
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert login.status_code == 200

    csrf_token = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    response = client.post(
        '/api/v1/auth/deactivate-self/',
        {'password': 'Wrong-Password-123!'},
        HTTP_X_CSRFTOKEN=csrf_token,
    )

    assert response.status_code == 400
    user.refresh_from_db()
    assert user.is_active is True


@pytest.mark.django_db
def test_mfa_flag_never_issues_password_only_jwt_when_challenge_unavailable():
    """A pre-existing MFA flag cannot be bypassed by knowing only the password."""
    from rest_framework_simplejwt.token_blacklist.models import OutstandingToken

    account = User.objects.create_user(
        email='mfa-fail-closed@example.invalid',
        password='Strong-Test-Password-123!',
        first_name='MFA',
        last_name='Enforced',
        two_factor_enabled=True,
        two_factor_secret='JBSWY3DPEHPK3PXP',
    )
    client = Client(enforce_csrf_checks=True)
    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']

    response = client.post(
        '/api/v1/auth/login/',
        {'email': account.email, 'password': 'Strong-Test-Password-123!'},
        HTTP_X_CSRFTOKEN=csrf,
    )

    assert response.status_code == 403
    assert 'Second-factor verification is required' in response.json()['detail']
    assert 'aegis_access' not in response.cookies
    assert 'aegis_refresh' not in response.cookies
    assert not OutstandingToken.objects.filter(user=account).exists()
    assert LoginAttempt.objects.get(email=account.email).success is False


@pytest.mark.django_db
def test_mfa_flag_wrong_password_does_not_disclose_enrollment():
    account = User.objects.create_user(
        email='mfa-wrong-password@example.invalid',
        password='Strong-Test-Password-123!',
        two_factor_enabled=True,
        two_factor_secret='JBSWY3DPEHPK3PXP',
    )
    client = Client(enforce_csrf_checks=True)
    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']

    response = client.post(
        '/api/v1/auth/login/',
        {'email': account.email, 'password': 'Wrong-Password-123!'},
        HTTP_X_CSRFTOKEN=csrf,
    )

    assert response.status_code == 401
    assert 'Second-factor verification' not in str(response.content)
    assert 'aegis_access' not in response.cookies
    assert 'aegis_refresh' not in response.cookies


@pytest.mark.django_db
def test_django_cookie_bearer_refresh_stale_access_cannot_revive_after_reactivation():
    from django_project.users.authentication import bump_auth_version
    from rest_framework.test import APIClient
    from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

    user = User.objects.create_user(
        email='generation-revocation@example.invalid',
        password='Strong-Test-Password-123!',
    )
    client = Client(enforce_csrf_checks=True)
    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    login = client.post('/api/v1/auth/login/', {
        'email': user.email, 'password': 'Strong-Test-Password-123!',
    }, HTTP_X_CSRFTOKEN=csrf)
    assert login.status_code == 200
    old_access = login.cookies['aegis_access'].value
    old_refresh = login.cookies['aegis_refresh'].value
    assert AccessToken(old_access)['auth_version'] == user.auth_version
    assert RefreshToken(old_refresh)['auth_version'] == user.auth_version
    assert client.get('/api/v1/auth/users/me/').status_code == 200

    user.is_active = False
    user.save(update_fields=['is_active'])
    bump_auth_version(user)
    user.is_active = True
    user.save(update_fields=['is_active'])

    assert client.get('/api/v1/auth/users/me/').status_code == 401
    bearer = APIClient()
    bearer.credentials(HTTP_AUTHORIZATION=f'Bearer {old_access}')
    assert bearer.get('/api/v1/auth/users/me/').status_code == 401

    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    client.cookies['aegis_refresh'] = old_refresh
    assert client.post('/api/v1/auth/refresh/', {},
                       HTTP_X_CSRFTOKEN=csrf).status_code == 401

    # Ordinary re-login issues new-generation tokens without recreating user.
    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    renewed = client.post('/api/v1/auth/login/', {
        'email': user.email, 'password': 'Strong-Test-Password-123!',
    }, HTTP_X_CSRFTOKEN=csrf)
    assert renewed.status_code == 200
    assert AccessToken(renewed.cookies['aegis_access'].value)[
        'auth_version'] == user.auth_version
    assert client.get('/api/v1/auth/users/me/').status_code == 200


@pytest.mark.django_db
def test_legacy_versionless_jwt_is_denied_without_recreating_user():
    from rest_framework.test import APIClient
    from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

    user = User.objects.create_user(
        email='legacy-jwt-revocation@example.invalid',
        password='Strong-Test-Password-123!',
    )
    legacy_access = str(AccessToken.for_user(user))
    legacy_refresh = str(RefreshToken.for_user(user))
    bearer = APIClient()
    bearer.credentials(HTTP_AUTHORIZATION=f'Bearer {legacy_access}')
    assert bearer.get('/api/v1/auth/users/me/').status_code == 401
    client = Client(enforce_csrf_checks=True)
    csrf = client.get('/api/v1/auth/csrf/').json()['csrfToken']
    client.cookies['aegis_refresh'] = legacy_refresh
    assert client.post('/api/v1/auth/refresh/', {},
                       HTTP_X_CSRFTOKEN=csrf).status_code == 401


@pytest.mark.django_db
def test_django_session_hash_invalidated_on_auth_version_change():
    """Django sessions cannot return after account suspension/reactivation."""
    from django_project.users.authentication import bump_auth_version
    account = User.objects.create_user(
        email='generation-django-session@example.invalid',
        password='Strong-Test-Password-123!',
    )
    old_hash = account.get_session_auth_hash()
    client = Client()
    client.force_login(account)
    assert client.get('/api/v1/auth/users/me/').status_code == 200

    account.is_active = False
    account.save(update_fields=['is_active'])
    bump_auth_version(account)
    account.is_active = True
    account.save(update_fields=['is_active'])
    assert account.get_session_auth_hash() != old_hash
    assert client.get('/api/v1/auth/users/me/').status_code in (401, 403)

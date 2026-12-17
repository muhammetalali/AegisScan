import uuid

import pytest
from django.contrib.auth import get_user_model
from django.http import JsonResponse
from django.test import RequestFactory

from django_project.audit.middleware import EnterpriseAuditMiddleware
from django_project.audit.models import AuditLog


@pytest.mark.django_db
def test_authenticated_state_changing_api_request_is_persisted():
    User = get_user_model()
    user = User.objects.create_user(
        email=f'audit-{uuid.uuid4().hex}@aegisscan.local',
        password='Strong-Audit-Pass!123',
        role='security_manager',
        is_active=True,
        is_verified=True,
    )
    request = RequestFactory().post('/api/v1/projects/', data={'name': 'audit-test'}, content_type='application/json')
    request.user = user

    middleware = EnterpriseAuditMiddleware(lambda _request: JsonResponse({'ok': True}, status=201))
    middleware.process_request(request)
    response = middleware.process_response(request, JsonResponse({'ok': True}, status=201))

    assert response.status_code == 201
    audit = AuditLog.objects.get(request_id=request._audit_request_id)
    assert audit.user_id == user.id
    assert audit.action == AuditLog.Action.API_REQUEST
    assert audit.result == AuditLog.Result.SUCCESS
    assert audit.resource_type == 'projects'
    assert audit.metadata['method'] == 'POST'
    assert audit.metadata['status_code'] == 201


@pytest.mark.django_db
def test_request_without_materialized_session_key_preserves_audit_evidence():
    request = RequestFactory().post(
        '/api/v1/auth/login/',
        data={'email': 'audit-session@example.invalid'},
        content_type='application/json',
    )
    request.user = type('AnonymousUser', (), {'is_authenticated': False})()
    request.session = type('Session', (), {'session_key': None})()

    middleware = EnterpriseAuditMiddleware(lambda _request: JsonResponse({'ok': True}, status=200))
    middleware.process_request(request)
    response = middleware.process_response(request, JsonResponse({'ok': True}, status=200))

    assert response.status_code == 200
    audit = AuditLog.objects.get(request_id=request._audit_request_id)
    assert audit.user is None
    assert audit.action == AuditLog.Action.API_REQUEST
    assert audit.result == AuditLog.Result.SUCCESS
    assert audit.resource_type == 'auth'
    assert audit.resource_id == 'login'
    assert audit.session_id == ''


@pytest.mark.django_db
def test_ignored_health_requests_do_not_create_audit_records():
    request = RequestFactory().post('/health', data={})
    request.user = type('User', (), {'is_authenticated': False})()
    middleware = EnterpriseAuditMiddleware(lambda _request: JsonResponse({'ok': True}, status=200))
    middleware.process_request(request)
    middleware.process_response(request, JsonResponse({'ok': True}, status=200))

    assert not AuditLog.objects.filter(request_id=request._audit_request_id).exists()


@pytest.mark.django_db
def test_production_mutation_cannot_return_2xx_when_audit_append_fails(settings, monkeypatch):
    from django_project.audit.middleware import AuditPersistenceError

    settings.DEBUG = False
    request = RequestFactory().post('/api/v1/projects/', data={})
    request.user = type('AnonymousUser', (), {'is_authenticated': False})()
    middleware = EnterpriseAuditMiddleware(lambda _request: JsonResponse({'ok': True}, status=201))
    middleware.process_request(request)
    monkeypatch.setattr(
        'django_project.audit.middleware.append_audit',
        lambda **_kwargs: (_ for _ in ()).throw(RuntimeError('audit store unavailable')),
    )

    # Django turns this response-phase exception into a 500; the original 201
    # is not returned. This does not assert rollback of any prior view effects.
    with pytest.raises(AuditPersistenceError, match='refusing the mutation response') as exc:
        middleware.process_response(request, JsonResponse({'ok': True}, status=201))
    assert isinstance(exc.value.__cause__, RuntimeError)


def test_read_request_is_not_failed_by_audit_append_outage(monkeypatch):
    request = RequestFactory().get('/api/v1/projects/')
    request.user = type('AnonymousUser', (), {'is_authenticated': False})()
    middleware = EnterpriseAuditMiddleware(lambda _request: JsonResponse({'ok': True}))
    middleware.process_request(request)
    monkeypatch.setattr(
        'django_project.audit.middleware.append_audit',
        lambda **_kwargs: (_ for _ in ()).throw(AssertionError('read must not append API audit')),
    )

    response = middleware.process_response(request, JsonResponse({'ok': True}))
    assert response.status_code == 200

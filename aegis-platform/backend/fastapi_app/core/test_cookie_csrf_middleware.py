from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fastapi_app.core.csrf import CookieCSRFMiddleware


@pytest.fixture
def client():
    app = FastAPI()
    calls = []

    @app.post('/mutate')
    async def mutate():
        calls.append('mutate')
        return {'ok': True}

    @app.post('/public-auth')
    async def public_auth():
        calls.append('public')
        return {'ok': True}

    @app.get('/read')
    async def read():
        calls.append('read')
        return {'ok': True}

    app.add_middleware(
        CookieCSRFMiddleware,
        allowed_origins=['https://app.example'],
    )
    with TestClient(app) as test_client:
        test_client.app_calls = calls
        yield test_client


def cookie_client(client):
    client.cookies.set('aegis_access', 'cookie-access-token')
    client.cookies.set('csrftoken', 'expected-csrf-token')
    return client


def test_cross_origin_cookie_mutation_rejected_even_with_matching_token(client):
    client = cookie_client(client)
    response = client.post(
        '/mutate',
        headers={'Origin': 'https://attacker.example', 'X-CSRFToken': 'expected-csrf-token'},
    )
    assert response.status_code == 403
    assert client.app_calls == []


def test_cookie_mutation_requires_csrf_header(client):
    client = cookie_client(client)
    response = client.post('/mutate', headers={'Origin': 'https://app.example'})
    assert response.status_code == 403
    assert client.app_calls == []


def test_cookie_mutation_rejects_mismatched_double_submit_token(client):
    client = cookie_client(client)
    response = client.post(
        '/mutate',
        headers={'Origin': 'https://app.example', 'X-CSRFToken': 'wrong-token'},
    )
    assert response.status_code == 403
    assert client.app_calls == []


@pytest.mark.parametrize('origin', ['https://app.example', None])
def test_cookie_mutation_accepts_valid_double_submit_token(client, origin):
    client = cookie_client(client)
    headers = {'X-CSRFToken': 'expected-csrf-token'}
    if origin:
        headers['Origin'] = origin
    response = client.post('/mutate', headers=headers)
    assert response.status_code == 200
    assert client.app_calls == ['mutate']


def test_cookie_mutation_accepts_same_origin_and_django_cookie_name(client):
    client = cookie_client(client)
    response = client.post(
        '/mutate',
        headers={'Origin': 'http://testserver', 'X-CSRFToken': 'expected-csrf-token'},
    )
    assert response.status_code == 200


def test_bearer_jwt_mutation_does_not_require_csrf_even_with_cookie_present(client):
    client = cookie_client(client)
    response = client.post(
        '/mutate',
        headers={
            'Authorization': 'Bearer explicit-jwt',
            'Origin': 'https://attacker.example',
        },
    )
    assert response.status_code == 200


def test_public_auth_without_cookie_and_safe_get_are_not_blocked(client):
    public = client.post('/public-auth', headers={'Origin': 'https://attacker.example'})
    assert public.status_code == 200

    client = cookie_client(client)
    read = client.get('/read', headers={'Origin': 'https://attacker.example'})
    assert read.status_code == 200
    assert client.app_calls == ['public', 'read']

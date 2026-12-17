from __future__ import annotations

import json
from types import SimpleNamespace

from asgiref.sync import sync_to_async

import pytest
from django.db import connections
from fastapi.testclient import TestClient

from django_project.assets.models import Asset, AssetAuthorization
from django_project.projects.models import Project
from django_project.scans.models import Scan
from django_project.users.models import User, UserRole
from fastapi_app.core import dependencies as core_dependencies
from fastapi_app.main import app
from fastapi_app.routers import scans as scans_router

pytestmark = pytest.mark.django_db(transaction=True)


async def _close_django_connections_for_testclient() -> None:
    """Close the Django ORM connection held by TestClient's thread-sensitive worker."""
    await sync_to_async(connections.close_all, thread_sensitive=True)()


@pytest.fixture
def api_fixture(transactional_db, monkeypatch):
    user = User.objects.create_user(
        email="scan-asset-reuse@example.invalid",
        password="Strong-Test-Password-123!",
        first_name="Scan",
        last_name="Regression",
        role=UserRole.SECURITY_ANALYST,
    )
    project = Project.objects.create(
        name="Scan Asset Reuse Regression",
        slug="scan-asset-reuse-regression",
        owner=user,
    )
    asset = Asset.objects.create(
        project=project,
        name="aegis-scan-target",
        slug="aegis-scan-target",
        type=Asset.Type.IP_ADDRESS,
        configuration={"host": "aegis-scan-target"},
        owner=user,
    )
    AssetAuthorization.objects.create(
        asset=asset,
        actor=user,
        authorized=True,
        target_snapshot="aegis-scan-target",
        reason="scan route contract fixture",
    )

    app.dependency_overrides[core_dependencies.get_current_user] = lambda: {
        "user_id": str(user.id),
        "is_staff": True,
    }

    def fake_delay(scan_id: str):
        return SimpleNamespace(id=f"test-task-{scan_id}")

    monkeypatch.setattr(scans_router.run_nmap_scan, "delay", fake_delay)
    monkeypatch.setattr(scans_router, "require_authorized_target", lambda target, **_kwargs: target)

    client = TestClient(app)
    with client:
        try:
            yield client, user, project, asset
        finally:
            if client.portal is not None:
                client.portal.call(_close_django_connections_for_testclient)
            app.dependency_overrides.clear()


def _body(project_id: str, asset_id: str) -> dict:
    return {
        "project_id": str(project_id),
        "asset_id": str(asset_id),
        "name": "Repeat Target Scan",
        "scan_type": "network",
        "engines": ["nmap"],
        "depth": "standard",
        "config": {"target": "aegis-scan-target"},
        "authorized": True,
    }


def test_create_scan_reuses_existing_authorized_asset(api_fixture):
    client, _, project, asset = api_fixture

    response = client.post("/scans/", json=_body(project.id, asset.id))

    assert response.status_code == 201
    payload = response.json()
    scan = Scan.objects.get(id=payload["id"])

    assert scan.asset_id == asset.id
    assert Asset.objects.filter(project=project, slug="aegis-scan-target").count() == 1


def test_primary_company_owner_works_across_projects_without_membership(api_fixture, settings):
    from fastapi_app.routers import capabilities as capability_routes

    client, employee, project, asset = api_fixture
    owner = User.objects.create_superuser(
        email=settings.AEGIS_PRIMARY_OWNER_EMAIL,
        password='Owner-Integration-Test-2026!',
    )
    owner.enabled_scan_types = []
    owner.save(update_fields=['enabled_scan_types'])
    assert owner.id != employee.id
    assert not project.members.filter(pk=owner.id).exists()
    assert owner.can_scan_type('network')

    app.dependency_overrides[core_dependencies.get_current_user] = lambda: {
        'user_id': str(owner.id), 'is_staff': True,
    }
    assert capability_routes._asset_for_execution.__wrapped__(
        str(asset.id), str(project.id), str(owner.id),
    ) == asset

    response = client.post('/scans/', json=_body(project.id, asset.id))
    assert response.status_code == 201, response.json()
    scan_id = response.json()['id']
    listed = client.get('/scans/')
    assert listed.status_code == 200
    assert scan_id in {row['id'] for row in listed.json()}

    for suffix in ('', '/logs', '/engine-executions'):
        detail = client.get(f'/api/v1/scans/{scan_id}{suffix}')
        assert detail.status_code == 200, detail.text

    asset_detail = client.get(f'/api/v1/assets/{asset.id}')
    assert asset_detail.status_code == 200
    assert asset_detail.json()['id'] == str(asset.id)

    # Bulk creation must honor the same primary-owner grant as other asset routes.
    imported = client.post(
        '/api/v1/assets/bulk-import',
        params={'project_id': str(project.id)},
        files={'file': (
            'company-assets.json',
            json.dumps([{'name': 'owner-cross-project-import', 'type': Asset.Type.IP_ADDRESS}]),
            'application/json',
        )},
    )
    assert imported.status_code == 201, imported.text
    assert len(imported.json()) == 1
    assert Asset.objects.filter(project=project, name='owner-cross-project-import').exists()


def test_create_scan_rejects_authorized_target_drift(api_fixture):
    client, _, project, asset = api_fixture
    asset.configuration = {"host": "different-target"}
    asset.save(update_fields=["configuration"])

    response = client.post("/scans/", json=_body(project.id, asset.id))

    assert response.status_code == 409
    assert "exactly match the authorized asset target" in response.json()["detail"]
    assert Scan.objects.filter(project=project).count() == 0


def test_inactive_asset_legacy_scan_route_rejects_before_dispatch(api_fixture):
    client, _, project, asset = api_fixture
    asset.is_active = False
    asset.save(update_fields=["is_active", "updated_at"])

    response = client.post(f"/api/v1/assets/{asset.id}/scan")

    assert response.status_code == 409
    assert response.json()["detail"] == "Asset is inactive and cannot be scanned"
    assert Scan.objects.filter(project=project).count() == 0


def test_manual_idempotency_key_reuses_existing_scan_without_second_dispatch(api_fixture, monkeypatch):
    client, _, project, asset = api_fixture
    calls = []

    def counted_delay(scan_id):
        calls.append(scan_id)
        return SimpleNamespace(id=f"test-task-{scan_id}")

    monkeypatch.setattr(scans_router.run_nmap_scan, "delay", counted_delay)
    payload = {**_body(project.id, asset.id), "idempotency_key": "repeat.manual.scan-20261008"}

    first = client.post("/scans/", json=payload)
    repeated = client.post("/scans/", json=payload)

    assert first.status_code == 201
    assert repeated.status_code == 201
    assert first.json()["id"] == repeated.json()["id"]
    assert len(calls) == 1
    assert Scan.objects.filter(project=project).count() == 1


def test_manual_idempotency_key_conflict_rejects_changed_options(api_fixture):
    client, _, project, asset = api_fixture
    payload = {**_body(project.id, asset.id), "idempotency_key": "repeat.manual.conflict-20261008"}

    first = client.post("/scans/", json=payload)
    changed = client.post("/scans/", json={**payload, "depth": "deep"})

    assert first.status_code == 201
    assert changed.status_code == 409
    assert "different scan request" in changed.json()["detail"]
    assert Scan.objects.filter(project=project).count() == 1


def test_manual_idempotency_replay_revalidates_authorization(api_fixture):
    client, user, project, asset = api_fixture
    payload = {**_body(project.id, asset.id), "idempotency_key": "repeat.manual.revoked-20261008"}
    assert client.post("/scans/", json=payload).status_code == 201

    AssetAuthorization.objects.create(
        asset=asset, actor=user, authorized=False,
        target_snapshot="aegis-scan-target", reason="revoke test scope",
    )
    replay = client.post("/scans/", json=payload)

    assert replay.status_code == 403
    assert Scan.objects.filter(project=project).count() == 1


def test_asset_scan_idempotency_key_reuses_existing_scan(api_fixture, monkeypatch):
    from fastapi_app.routers import assets as assets_router

    client, _, project, asset = api_fixture
    calls = []

    def counted_delay(scan_id):
        calls.append(scan_id)
        return SimpleNamespace(id=f"test-task-{scan_id}")

    monkeypatch.setattr(scans_router.run_nmap_scan, "delay", counted_delay)
    url = f"/api/v1/assets/{asset.id}/scan?idempotency_key=repeat.asset.scan-20261008"

    first = client.post(url)
    repeated = client.post(url)

    assert first.status_code == 200
    assert repeated.status_code == 200
    assert first.json()["scan_id"] == repeated.json()["scan_id"]
    assert first.json()["idempotency_reused"] is False
    assert repeated.json()["idempotency_reused"] is True
    assert len(calls) == 1
    assert Scan.objects.filter(project=project).count() == 1



def test_asset_scan_reuses_single_authoritative_scope_check(api_fixture, monkeypatch):
    client, _, project, asset = api_fixture
    checked = []

    def verify_bound_target(target, **kwargs):
        checked.append((target, kwargs.get('approved_target')))
        assert target == asset.configuration['host']
        assert kwargs.get('approved_target') == target
        return target

    # This is the _create_scan bound-authorization check, not a second
    # unenforced static-allowlist call from the asset convenience route.
    monkeypatch.setattr(scans_router, 'require_authorized_target', verify_bound_target)
    response = client.post(f'/api/v1/assets/{asset.id}/scan')
    assert response.status_code == 200, response.text
    assert len(checked) == 1
    assert response.json()['authorization_decision_id']
    assert Scan.objects.filter(project=project, asset=asset).count() == 1


def test_asset_one_click_scan_honors_revoke_after_existing_approval(api_fixture):
    client, user, project, asset = api_fixture
    AssetAuthorization.objects.create(
        asset=asset, actor=user, authorized=False,
        target_snapshot=asset.configuration['host'],
        reason='Revoke prior authorization before convenience scan',
    )
    response = client.post(f'/api/v1/assets/{asset.id}/scan')
    assert response.status_code == 403
    assert Scan.objects.filter(project=project).count() == 0

def test_rejects_invalid_scan_idempotency_key(api_fixture):
    client, _, project, asset = api_fixture
    payload = {**_body(project.id, asset.id), "idempotency_key": "!bad"}
    response = client.post("/scans/", json=payload)
    assert response.status_code == 400
    assert Scan.objects.filter(project=project).count() == 0


def test_concurrent_same_key_claims_one_scan_atomically(api_fixture, monkeypatch):
    """Competing inserts claim once on PostgreSQL and lock-retrying SQLite."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock
    from django.db import connection, connections

    _, user, project, asset = api_fixture
    barrier = Barrier(2)
    insert_barrier = Barrier(2)
    insert_finished_barrier = Barrier(2)
    original_create = Scan.objects.create
    create_guard = Lock()
    create_attempts = 0

    def synchronized_create(**kwargs):
        # Force both deferred SQLite transactions to read before either tries
        # its INSERT. This deterministically exercises the table-lock race
        # instead of relying on thread scheduling to expose it intermittently.
        nonlocal create_attempts
        with create_guard:
            create_attempts += 1
            attempt = create_attempts
        sqlite_race = connection.vendor == 'sqlite' and attempt <= 2
        if sqlite_race:
            insert_barrier.wait(timeout=10)
        try:
            return original_create(**kwargs)
        finally:
            if sqlite_race:
                # Keep the winner's transaction open until the loser has
                # attempted its INSERT, guaranteeing the lock upgrade race.
                insert_finished_barrier.wait(timeout=10)

    monkeypatch.setattr(Scan.objects, 'create', synchronized_create)
    payload = scans_router.ScanCreate(
        **{
            **_body(project.id, asset.id),
            'idempotency_key': 'concurrent.manual.claim-20261008',
        },
    )

    def submit():
        barrier.wait(timeout=10)
        try:
            # Invoke sync ORM implementation in genuinely independent DB threads.
            return scans_router._create_scan.__wrapped__(payload, str(user.id))
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit) for _ in range(2)]
        results = [future.result(timeout=20) for future in futures]

    assert results[0][0].id == results[1][0].id
    assert sorted(r[2] for r in results) == [False, True]
    assert Scan.objects.filter(project=project).count() == 1


def test_intentional_rescans_without_key_remain_distinct(api_fixture):
    client, _, project, asset = api_fixture
    first = client.post('/scans/', json=_body(project.id, asset.id))
    second = client.post('/scans/', json=_body(project.id, asset.id))
    assert first.status_code == second.status_code == 201
    assert first.json()['id'] != second.json()['id']
    assert Scan.objects.filter(project=project).count() == 2


def test_scan_create_requires_scan_create_even_when_type_is_enabled(api_fixture):
    client, user, project, asset = api_fixture
    user.granted_permissions = ['project.read']
    user.enabled_scan_types = [Scan.Type.NETWORK]
    user.save(update_fields=['granted_permissions', 'enabled_scan_types'])
    denied = client.post('/scans/', json=_body(project.id, asset.id))
    assert denied.status_code == 403
    assert Scan.objects.filter(project=project).count() == 0

    user.granted_permissions = ['project.read', 'scan.create']
    user.save(update_fields=['granted_permissions'])
    allowed = client.post('/scans/', json=_body(project.id, asset.id))
    assert allowed.status_code == 201, allowed.text
    assert Scan.objects.filter(project=project).count() == 1


def test_scan_delete_requires_scan_control_permission_and_preserves_evidence(api_fixture):
    from django_project.evidence.models import Evidence

    client, user, project, asset = api_fixture
    scan = Scan.objects.create(
        project=project, asset=asset, name='Evidence-backed Scan',
        scan_type=Scan.Type.NETWORK, initiated_by=user, status=Scan.Status.COMPLETED,
    )
    evidence = Evidence.objects.create(
        scan=scan, asset=asset, source='nmap', evidence_type='scanner_output',
        raw_output='<retained-evidence/>', collected_by=user,
    )
    response = client.delete(f'/scans/{scan.pk}')
    assert response.status_code == 403, response.text
    user.role = UserRole.SECURITY_MANAGER
    user.granted_permissions = ['scan.cancel', 'project.read']
    user.save(update_fields=['role', 'granted_permissions'])
    protected = client.delete(f'/scans/{scan.pk}')
    assert protected.status_code == 409, protected.text
    assert Scan.objects.filter(pk=scan.pk).exists()
    assert Evidence.objects.filter(pk=evidence.pk).exists()

    pending = Scan.objects.create(
        project=project, asset=asset, name='Never Executed',
        scan_type=Scan.Type.NETWORK, initiated_by=user, status=Scan.Status.PENDING,
    )
    removed = client.delete(f'/scans/{pending.pk}')
    assert removed.status_code == 200, removed.text
    assert not Scan.objects.filter(pk=pending.pk).exists()


def test_scan_read_routes_deny_then_allow_explicit_permission(api_fixture):
    client, user, project, asset = api_fixture
    scan = Scan.objects.create(
        project=project, asset=asset, name='Read permission regression',
        scan_type=Scan.Type.NETWORK, initiated_by=user, status=Scan.Status.COMPLETED,
    )
    paths = [
        '/scans/',
        f'/scans/{scan.pk}',
        f'/scans/{scan.pk}/logs',
        f'/scans/{scan.pk}/engine-executions',
        f'/scans/{scan.pk}/progress',
        '/api/v1/evidence/',
    ]

    user.granted_permissions = ['project.read']
    user.save(update_fields=['granted_permissions'])
    for path in paths:
        denied = client.get(path)
        assert denied.status_code == 403, (path, denied.text)
        assert denied.json()['detail'] == 'Permission required: scan.read'

    user.granted_permissions = ['project.read', 'scan.read']
    user.save(update_fields=['granted_permissions'])
    for path in paths:
        allowed = client.get(path)
        assert allowed.status_code == 200, (path, allowed.text)


@pytest.mark.parametrize(
    ('action', 'orchestrator_method', 'permission'),
    [
        ('start', 'start_scan', 'scan.create'),
        ('pause', 'pause_scan', 'scan.restart'),
        ('resume', 'resume_scan', 'scan.restart'),
        ('cancel', 'cancel_scan', 'scan.cancel'),
        ('restart', 'restart_scan', 'scan.restart'),
    ],
)
def test_scan_control_routes_deny_without_specific_permission(
    api_fixture, monkeypatch, action, orchestrator_method, permission,
):
    from unittest.mock import AsyncMock
    from fastapi_app import main as main_module

    client, user, project, asset = api_fixture
    scan = Scan.objects.create(
        project=project, asset=asset, name=f'{action} permission regression',
        scan_type=Scan.Type.NETWORK, initiated_by=user, status=Scan.Status.PENDING,
    )
    user.granted_permissions = ['project.read', 'scan.read']
    user.save(update_fields=['granted_permissions'])
    orchestrator_call = AsyncMock(return_value={'status': 'unexpected'})
    monkeypatch.setattr(main_module.scan_orchestrator, orchestrator_method, orchestrator_call)

    response = client.post(f'/scans/{scan.pk}/{action}')

    assert response.status_code == 403, response.text
    assert response.json()['detail'] == f'Permission required: {permission}'
    orchestrator_call.assert_not_awaited()


@pytest.mark.parametrize(
    ('action', 'orchestrator_method', 'result_status'),
    [('pause', 'pause_scan', 'paused'), ('resume', 'resume_scan', 'running')],
)
def test_pause_resume_allow_scan_restart_and_call_orchestrator(
    api_fixture, monkeypatch, action, orchestrator_method, result_status,
):
    from unittest.mock import AsyncMock
    from fastapi_app import main as main_module

    client, user, project, asset = api_fixture
    scan = Scan.objects.create(
        project=project, asset=asset, name=f'{action} allow regression',
        scan_type=Scan.Type.NETWORK, initiated_by=user, status=Scan.Status.RUNNING,
    )
    user.granted_permissions = ['project.read', 'scan.read', 'scan.restart']
    user.save(update_fields=['granted_permissions'])
    orchestrator_call = AsyncMock(return_value={'status': result_status})
    monkeypatch.setattr(main_module.scan_orchestrator, orchestrator_method, orchestrator_call)

    response = client.post(f'/scans/{scan.pk}/{action}')

    assert response.status_code == 200, response.text
    assert response.json()['status'] == result_status
    orchestrator_call.assert_awaited_once()
    assert orchestrator_call.await_args.args[0] == str(scan.pk)
    assert orchestrator_call.await_args.args[1]['user_id'] == str(user.pk)

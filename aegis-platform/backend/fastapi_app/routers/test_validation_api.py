from __future__ import annotations

from types import SimpleNamespace

import pytest
from asgiref.sync import sync_to_async
from django.db import connections
from fastapi.testclient import TestClient

from django_project.assets.models import Asset, AssetAuthorization
from django_project.projects.models import Project
from django_project.scans.models import Scan
from django_project.users.models import User, UserRole
from django_project.vulnerabilities.models import Vulnerability
from django_project.evidence.models import Evidence, ValidationRun
from fastapi_app.core import dependencies as core_dependencies
from fastapi_app.main import app
from fastapi_app.routers import validations as validations_router


# FastAPI TestClient executes async endpoints outside pytest-django's main test
# thread. The handlers access Django ORM through sync_to_async, therefore API
# tests require a transactional DB so fixture-created rows are visible from
# the request thread. The fixture below also requests transactional_db
# explicitly, so this contract cannot be weakened by a future test marker.
pytestmark = pytest.mark.django_db(transaction=True)


async def _close_django_connections_for_testclient() -> None:
    """Close the Django ORM connection held by TestClient's thread-sensitive worker."""
    await sync_to_async(connections.close_all, thread_sensitive=True)()


@pytest.fixture
def api_fixture(transactional_db, monkeypatch):
    monkeypatch.setenv("AUTHORIZED_SCAN_TARGETS", "aegis-scan-target")

    user = User.objects.create_user(
        email="validation-api-regression@example.invalid",
        password="Strong-Test-Password-123!",
        first_name="Validation",
        last_name="API",
        role=UserRole.SECURITY_ANALYST,
    )
    project = Project.objects.create(
        name="Validation API Regression",
        slug="validation-api-regression",
        owner=user,
    )
    asset = Asset.objects.create(
        project=project,
        name="Authorized API Target",
        slug="authorized-api-target",
        type=Asset.Type.IP_ADDRESS,
        environment=Asset.Environment.PRODUCTION,
        criticality=Asset.Criticality.HIGH,
        configuration={"host": "aegis-scan-target", "authorized": True},
        owner=user,
    )
    AssetAuthorization.objects.create(
        asset=asset, actor=user, authorized=True,
        target_snapshot='aegis-scan-target', reason='Validation API test grant',
    )
    scan = Scan.objects.create(
        project=project,
        name="Validation API Regression Scan",
        scan_type=Scan.Type.NETWORK,
        depth=Scan.Depth.QUICK,
        asset=asset,
        engines=["nmap"],
        config={"target": "aegis-scan-target"},
        initiated_by=user,
    )
    finding = Vulnerability.objects.create(
        scan=scan,
        project=project,
        asset=asset,
        title="Exposed TCP port 80 (http / nginx)",
        description="Nmap observed an open network service on the authorized asset.",
        severity=Vulnerability.Severity.INFO,
        status=Vulnerability.Status.OPEN,
        confidence=Vulnerability.Confidence.HIGH,
        source_engine="nmap",
        raw_data={
            "ip": "172.18.0.4",
            "port": 80,
            "state": "open",
            "product": "nginx",
            "service": "http",
            "version": "1.31.4",
            "protocol": "tcp",
        },
    )

    app.dependency_overrides[core_dependencies.get_current_user] = lambda: {
        "user_id": str(user.id),
        "is_staff": True,
    }

    client = TestClient(app)
    with client:
        try:
            yield client, user, finding
        finally:
            if client.portal is not None:
                client.portal.call(_close_django_connections_for_testclient)
            app.dependency_overrides.clear()


def _create_body(finding_id: str) -> dict:
    return {
        "finding_id": finding_id,
        "target_type": "ip",
        "target_value": "aegis-scan-target",
        "profile": "quick",
        "engines": ["nmap"],
        "scope": "aegis-scan-target",
        "authorized": True,
        "include_subdomains": False,
        "duration_minutes": 5,
        "rate_limit": 5,
        "extra": {},
    }


def _completed_validation(user, finding, *, finding_present: bool) -> ValidationRun:
    validation = ValidationRun.objects.create(
        user=user,
        finding=finding,
        target_type="ip",
        target_value="aegis-scan-target",
        scope="aegis-scan-target",
        profile="quick",
        engines=["nmap"],
        authorized=True,
        status=ValidationRun.Status.COMPLETED,
        progress=100,
        current_phase="completed",
        result={
            "tool": "nmap",
            "target": "aegis-scan-target",
            "exit_code": 0,
            "finding_present": finding_present,
        },
    )
    evidence = Evidence.objects.create(
        scan=finding.scan,
        asset=finding.asset,
        finding=finding,
        source="nmap",
        evidence_type="validation_output",
        raw_output="<nmaprun />" if finding_present else "<nmaprun><closed /></nmaprun>",
        metadata={
            "format": "xml",
            "target": "aegis-scan-target",
            "validation_id": str(validation.id),
            "finding_present": finding_present,
        },
        collected_by=user,
    )
    validation.result = {
        **validation.result,
        "evidence_id": str(evidence.id),
    }
    validation.save(update_fields=["result"])
    validation.completed_at = validation.created_at
    validation.save(update_fields=["completed_at"])
    return validation


def test_validation_create_api_persists_finding_link_and_queues_task(api_fixture, monkeypatch):
    client, user, finding = api_fixture
    called = {}

    def fake_delay(validation_id: str):
        called["validation_id"] = validation_id
        return SimpleNamespace(id="api-regression-task-id")

    monkeypatch.setattr(validations_router, "validate_nmap_finding_e2e", SimpleNamespace(delay=fake_delay))

    response = client.post("/api/v1/validations", json=_create_body(str(finding.id)))

    assert response.status_code == 201
    payload = response.json()
    assert payload["finding_id"] == str(finding.id)
    assert payload["status"] == "queued"
    assert payload["engines"] == ["nmap"]
    assert called["validation_id"] == payload["id"]

    validation = ValidationRun.objects.get(id=payload["id"])
    assert validation.user_id == user.id
    assert validation.finding_id == finding.id
    assert validation.authorized is True
    assert validation.authorization_decision_id == finding.asset.authorization_records.first().id
    assert payload["authorization_decision_id"] == str(validation.authorization_decision_id)
    assert validation.celery_task_id == "api-regression-task-id"


def test_validation_create_api_rejects_wrong_target_before_queue(api_fixture, monkeypatch):
    client, _, finding = api_fixture
    called = False

    def fail_delay(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("queue must not be reached when target does not match finding asset")

    monkeypatch.setattr(validations_router, "validate_nmap_finding_e2e", SimpleNamespace(delay=fail_delay))
    body = _create_body(str(finding.id))
    body["target_value"] = "wrong-target"

    response = client.post("/api/v1/validations", json=body)

    assert response.status_code == 400
    assert "exactly match" in response.json()["detail"]
    assert called is False


def test_validation_progress_api_returns_not_found_for_unknown_uuid(api_fixture):
    client, _, _ = api_fixture

    response = client.get("/api/v1/validations/00000000-0000-0000-0000-000000000000/progress")

    assert response.status_code == 404
    assert response.json()["detail"] == "Validation not found"


def test_validation_progress_api_rejects_malformed_uuid_without_orm_error(api_fixture):
    client, _, _ = api_fixture

    response = client.get("/api/v1/validations/not-a-uuid/progress")

    assert response.status_code == 422
    assert response.json()["detail"][0]["type"] == "uuid_parsing"


def test_validation_evidence_api_returns_legacy_validation_lineage(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)

    response = client.get(f"/api/v1/validations/{validation.id}/evidence")

    assert response.status_code == 200
    payload = response.json()
    assert len(payload) == 1
    assert payload[0]["finding_id"] == str(finding.id)
    assert payload[0]["source"] == "nmap"
    assert payload[0]["evidence_type"] == "validation_output"
    assert payload[0]["metadata"]["validation_id"] == str(validation.id)


def test_validation_evidence_api_returns_canonical_validation_run_lineage(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)
    evidence = Evidence.objects.get(id=validation.result["evidence_id"])
    evidence.metadata = {
        **evidence.metadata,
        "validation_run_id": str(validation.id),
    }
    evidence.save(update_fields=["metadata"])

    response = client.get(f"/api/v1/validations/{validation.id}/evidence")

    assert response.status_code == 200
    payload = response.json()
    assert len(payload) == 1
    assert payload[0]["id"] == str(evidence.id)
    assert payload[0]["metadata"]["validation_run_id"] == str(validation.id)


def test_validation_results_workspace_uses_only_persisted_finding_and_evidence(api_fixture):
    client, user, finding = api_fixture
    finding.remediation = "Close the unused service or restrict it to the approved network."
    finding.raw_data = {**finding.raw_data, "impact": "An unnecessary service increases the exposed attack surface."}
    finding.save(update_fields=["remediation", "raw_data"])
    validation = _completed_validation(user, finding, finding_present=True)

    response = client.get(f"/api/v1/validations/{validation.id}/results")

    assert response.status_code == 200
    payload = response.json()
    assert payload["overview"] == {
        "risk_score": finding.risk_score,
        "findings_count": 1,
        "assets_count": 1,
        "evidence_count": 1,
        "severity_counts": {"info": 1},
        "engines_executed": 1,
        "validation_summary": "completed; progress 100%; phase completed",
    }
    assert payload["findings"][0]["id"] == str(finding.id)
    assert payload["findings"][0]["confidence"] == "high"
    assert payload["findings"][0]["evidence_ids"] == [validation.result["evidence_id"]]
    assert payload["controls"][0]["remediation"] == finding.remediation
    assert payload["result"]["finding_present"] is True


def test_validation_findings_supports_real_filters_and_unknown_validation(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)

    match = client.get(f"/api/v1/validations/{validation.id}/findings?severity=info&q=nginx")
    miss = client.get(f"/api/v1/validations/{validation.id}/findings?severity=critical")
    unknown = client.get("/api/v1/validations/00000000-0000-0000-0000-000000000000/results")

    assert match.status_code == 200
    assert [item["id"] for item in match.json()["items"]] == [str(finding.id)]
    assert miss.status_code == 200
    assert miss.json() == {"items": []}
    assert unknown.status_code == 404


def test_verify_api_returns_409_when_latest_validation_still_detects_finding(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)

    response = client.post(f"/vulnerabilities/{finding.id}/verify")

    assert response.status_code == 409
    assert response.json()["detail"] == "The latest authorized validation still detects the finding; fix cannot be verified."
    finding.refresh_from_db()
    assert finding.validation_status == ""
    assert ValidationRun.objects.filter(id=validation.id).exists()


def test_verify_api_returns_verified_for_completed_negative_validation(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=False)

    response = client.post(f"/vulnerabilities/{finding.id}/verify")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "verified"
    assert payload["vulnerability_id"] == str(finding.id)
    assert payload["validation_id"] == str(validation.id)
    assert payload["verified_evidence_count"] == 1
    assert payload["validated_at"]

    finding.refresh_from_db()
    assert finding.validation_status == "verified"
    assert finding.validated_by_id == user.id
    assert finding.verified_evidence_count == 1


def test_verify_api_requires_finding_linked_completed_authorized_validation(api_fixture):
    client, user, finding = api_fixture
    ValidationRun.objects.create(
        user=user,
        finding=finding,
        target_type="ip",
        target_value="aegis-scan-target",
        scope="aegis-scan-target",
        profile="quick",
        engines=["nmap"],
        authorized=True,
        status=ValidationRun.Status.RUNNING,
    )

    response = client.post(f"/vulnerabilities/{finding.id}/verify")

    assert response.status_code == 409
    assert response.json()["detail"] == "Fix verification requires the latest validation to be completed and authorized."


def test_validation_workspace_hides_current_finding_after_explicit_negative_result(api_fixture):
    client, user, finding = api_fixture
    finding.remediation = "This remediation must not be presented as still applicable."
    finding.save(update_fields=["remediation"])
    validation = _completed_validation(user, finding, finding_present=False)

    response = client.get(f"/api/v1/validations/{validation.id}/results")
    filtered = client.get(f"/api/v1/validations/{validation.id}/findings")

    assert response.status_code == 200
    payload = response.json()
    assert payload["overview"] == {
        "risk_score": 0,
        "findings_count": 0,
        "assets_count": 0,
        "evidence_count": 1,
        "severity_counts": {},
        "engines_executed": 1,
        "validation_summary": "completed; progress 100%; phase completed",
    }
    assert payload["findings"] == []
    assert payload["assets"] == []
    assert payload["controls"] == []
    assert payload["result"]["finding_present"] is False
    assert filtered.status_code == 200
    assert filtered.json() == {"items": []}
    evidence = client.get(f"/api/v1/validations/{validation.id}/evidence")
    assert evidence.status_code == 200
    assert len(evidence.json()) == payload["overview"]["evidence_count"] == 1


def test_validation_workspace_legacy_missing_finding_marker_preserves_result(api_fixture):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)
    result = dict(validation.result)
    result.pop("finding_present")
    validation.result = result
    validation.save(update_fields=["result"])

    response = client.get(f"/api/v1/validations/{validation.id}/results")

    assert response.status_code == 200
    payload = response.json()
    assert payload["overview"]["findings_count"] == 1
    assert payload["overview"]["assets_count"] == 1
    assert payload["overview"]["evidence_count"] == 1
    assert payload["findings"][0]["id"] == str(finding.id)
    assert "finding_present" not in payload["result"]


def test_validation_detail_access_tracks_project_membership_not_run_ownership(api_fixture, settings):
    client, project_owner, finding = api_fixture
    validation = _completed_validation(project_owner, finding, finding_present=True)
    detail_paths = [
        f"/api/v1/validations/{validation.id}",
        f"/api/v1/validations/{validation.id}/result",
        f"/api/v1/validations/{validation.id}/results",
        f"/api/v1/validations/{validation.id}/findings",
        f"/api/v1/validations/{validation.id}/evidence",
        f"/api/v1/validations/{validation.id}/progress",
        f"/api/v1/assurance/graph/validations/{validation.id}",
    ]

    member = User.objects.create_user(
        email="validation-removed-member@example.invalid",
        password="Strong-Test-Password-123!",
        role=UserRole.VIEWER,
    )
    validation.user = member
    validation.save(update_fields=["user"])
    finding.project.members.add(member)

    def request_as(actor, path):
        app.dependency_overrides[core_dependencies.get_current_user] = lambda: {
            "user_id": str(actor.id), "is_staff": actor.is_staff,
        }
        return client.get(path)

    # The historical run owner is also a current project member: all detailed
    # finding/asset/evidence representations remain available.
    for path in detail_paths:
        response = request_as(member, path)
        assert response.status_code == 200, (path, response.text)

    other_member = User.objects.create_user(
        email="validation-other-member@example.invalid",
        password="Strong-Test-Password-123!",
        role=UserRole.VIEWER,
    )
    finding.project.members.add(other_member)
    for path in detail_paths:
        response = request_as(other_member, path)
        assert response.status_code == 404, (path, response.text)
    other_member_list = request_as(other_member, "/api/v1/validations")
    assert str(validation.id) not in {item["id"] for item in other_member_list.json()}

    # Removing membership revokes access even though ValidationRun.user_id is
    # unchanged. Avoid an existence disclosure on every detailed read.
    finding.project.members.remove(member)
    for path in detail_paths:
        response = request_as(member, path)
        assert response.status_code == 404, (path, response.text)
    listed = request_as(member, "/api/v1/validations")
    assert listed.status_code == 200
    assert str(validation.id) not in {item["id"] for item in listed.json()}

    primary_owner = User.objects.create_superuser(
        email=settings.AEGIS_PRIMARY_OWNER_EMAIL,
        password="Primary-Owner-Test-Password-123!",
    )
    for path in detail_paths:
        response = request_as(primary_owner, path)
        assert response.status_code == 200, (path, response.text)

    # Project ownership alone does not transfer another employee's run. The
    # documented primary company owner above is the sole cross-owner exception.
    for path in detail_paths:
        response = request_as(project_owner, path)
        assert response.status_code == 404, (path, response.text)


@pytest.mark.parametrize("status", [ValidationRun.Status.QUEUED, ValidationRun.Status.FAILED])
def test_validation_workspace_non_completed_run_has_evidence_but_no_finding_outcome(api_fixture, status):
    client, user, finding = api_fixture
    validation = _completed_validation(user, finding, finding_present=True)
    result = dict(validation.result)
    result.pop("finding_present")
    validation.result = result
    validation.status = status
    validation.current_phase = status
    validation.progress = 0 if status == ValidationRun.Status.QUEUED else 100
    validation.save(update_fields=["result", "status", "current_phase", "progress"])

    response = client.get(f"/api/v1/validations/{validation.id}/results")
    filtered = client.get(f"/api/v1/validations/{validation.id}/findings")
    evidence = client.get(f"/api/v1/validations/{validation.id}/evidence")

    assert response.status_code == 200
    payload = response.json()
    assert payload["overview"]["risk_score"] == 0
    assert payload["overview"]["findings_count"] == 0
    assert payload["overview"]["assets_count"] == 0
    assert payload["overview"]["evidence_count"] == 1
    assert payload["overview"]["severity_counts"] == {}
    assert payload["findings"] == []
    assert payload["assets"] == []
    assert payload["controls"] == []
    assert filtered.json() == {"items": []}
    assert len(evidence.json()) == 1

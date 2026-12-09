from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "scripts" / "ci" / "agom_direct_mutation_guard.py"
SPEC = importlib.util.spec_from_file_location("agom_direct_mutation_guard", MODULE_PATH)
assert SPEC and SPEC.loader
guard = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = guard
SPEC.loader.exec_module(guard)


def codes(source: str, path: str = "aegis-platform/backend/fastapi_app/routers/example.py") -> set[str]:
    return {item.code for item in guard.scan_source(source, path)}


def test_rejects_immutable_ledger_write_outside_owner():
    source = """
from django_project.assets.models import AssetAuthorization
AssetAuthorization.objects.create(asset_id='1', authorized=True)
"""
    assert "AGOM-LEDGER-WRITE" in codes(source)


def test_allows_immutable_ledger_write_in_canonical_owner():
    source = """
from django_project.assets.models import AssetAuthorization
AssetAuthorization.objects.create(asset_id='1', authorized=True)
"""
    path = "aegis-platform/backend/fastapi_app/services/asset_authorization_governance.py"
    assert guard.scan_source(source, path) == []


def test_rejects_terminal_finding_status_assignment_outside_owner():
    source = """
terminal = Vulnerability.Status.FIXED
finding.status = terminal
finding.save(update_fields=['status'])
"""
    assert "AGOM-DIRECT-STATUS" in codes(source)


def test_local_terminal_constant_without_domain_write_is_not_a_violation():
    source = "terminal = Vulnerability.Status.FIXED"
    assert "AGOM-DIRECT-STATUS" not in codes(source)


def test_rejects_generic_remediation_closed_invocation():
    source = "transition(validation.id, RemediationState.CLOSED, reason='bypass')"
    assert "AGOM-REMEDIATION-CLOSE" in codes(source)


def test_rejects_asset_authorization_projection_mutation():
    source = """
configuration = dict(asset.configuration or {})
configuration['authorized'] = True
asset.configuration = configuration
"""
    result = codes(source)
    assert "AGOM-ASSET-AUTH-PROJECTION" in result
    assert "AGOM-ASSET-CONFIG-REPLACE" in result


def test_terminal_status_in_read_filters_is_not_a_domain_write():
    source = """
fixed = Vulnerability.objects.filter(status=Vulnerability.Status.FIXED)
other = Vulnerability.objects.exclude(status=Vulnerability.Status.CONFIRMED)
"""
    assert "AGOM-DIRECT-STATUS" not in codes(source)


def test_terminal_status_in_domain_create_and_update_is_rejected():
    source = """
Vulnerability.objects.create(status=Vulnerability.Status.FIXED)
Vulnerability.objects.filter(pk='id').update(status=Vulnerability.Status.CONFIRMED)
"""
    assert "AGOM-DIRECT-STATUS" in codes(source)


def test_authorization_preserving_configuration_assignment_is_allowed():
    source = """
refreshed = replace_asset_configuration_preserving_authorization(asset.configuration, incoming)
Asset.objects.filter(pk=asset.pk).update(configuration=refreshed)
asset.configuration = refreshed
"""
    assert "AGOM-ASSET-CONFIG-REPLACE" not in codes(source)


def test_untracked_configuration_assignment_is_still_rejected():
    source = "asset.configuration = incoming"
    assert "AGOM-ASSET-CONFIG-REPLACE" in codes(source)


def test_script_exemption_is_limited_to_reality_and_e2e_harnesses():
    operational = ROOT / 'aegis-platform/backend/scripts/remote_backup.py'
    reality = ROOT / 'aegis-platform/backend/scripts/governed_oast_reality.py'
    e2e = ROOT / 'aegis-platform/backend/scripts/offensive_validation_celery_e2e.py'
    assert guard.is_production_python(operational)
    assert not guard.is_production_python(reality)
    assert not guard.is_production_python(e2e)


def test_current_repository_has_no_direct_mutation_bypass():
    violations = guard.scan_repo(ROOT)
    assert violations == [], "\n".join(item.render() for item in violations)



def test_rejects_campaign_completion_outside_campaign_governance_owner():
    source = """
campaign.status = AdversaryCampaign.Status.COMPLETED
campaign.save(update_fields=['status'])
"""
    assert "AGOM-DIRECT-STATUS" in codes(source)


def test_allows_campaign_completion_in_canonical_owner():
    source = """
campaign.status = AdversaryCampaign.Status.COMPLETED
campaign.save(update_fields=['status'])
"""
    path = "aegis-platform/backend/fastapi_app/services/campaign_objective_assurance.py"
    assert guard.scan_source(source, path) == []



def test_rejects_asset_hard_delete_outside_authoritative_owner():
    source = """
asset = get_asset()
asset.delete()
"""
    assert "AGOM-ASSET-HARD-DELETE" in codes(source)


def test_allows_asset_hard_delete_in_authoritative_owner():
    source = """
asset = get_asset()
asset.delete()
"""
    path = "aegis-platform/backend/fastapi_app/services/asset_authorization_governance.py"
    assert guard.scan_source(source, path) == []



def test_rejects_governed_work_claim_mutation_outside_work_queue_authority():
    source = """
from enterprise.work_queue_models import GovernedWorkClaim
claim = GovernedWorkClaim.objects.get(pk='claim-id')
claim.version += 1
claim.save(update_fields=['version'])
"""
    assert "AGOM-LEDGER-WRITE" in codes(source)


def test_rejects_governed_work_event_creation_outside_work_queue_authority():
    source = """
from enterprise.work_queue_models import GovernedWorkClaimEvent
GovernedWorkClaimEvent.objects.create(sequence=1)
"""
    assert "AGOM-LEDGER-WRITE" in codes(source)



def test_rejects_ledger_manager_create_through_getattr():
    source = "getattr(AssetAuthorization.objects, 'create')(asset_id='1', authorized=True)"
    assert "AGOM-LEDGER-WRITE" in codes(source)


def test_rejects_tainted_ledger_save_through_getattr():
    source = """
row = FindingConfirmation.objects.get(pk='confirmation-id')
getattr(row, 'save')()
"""
    assert "AGOM-LEDGER-WRITE" in codes(source)


def test_allows_tainted_ledger_save_through_getattr_in_canonical_owner():
    source = """
row = FindingConfirmation.objects.get(pk='confirmation-id')
getattr(row, 'save')()
"""
    path = "aegis-platform/backend/fastapi_app/services/finding_confirmation.py"
    assert guard.scan_source(source, path) == []


def test_rejects_asset_hard_delete_through_getattr():
    source = "getattr(asset, 'delete')()"
    assert "AGOM-ASSET-HARD-DELETE" in codes(source)


def test_rejects_terminal_status_create_through_getattr():
    source = "getattr(Vulnerability.objects, 'create')(status=Vulnerability.Status.FIXED)"
    assert "AGOM-DIRECT-STATUS" in codes(source)

from __future__ import annotations

import os
from typing import Any, List, Optional
from uuid import UUID

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'django_project.settings')
import django
django.setup()

from asgiref.sync import sync_to_async
from django.db import transaction
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

from django_project.evidence.models import Evidence, ValidationRun
from django_project.vulnerabilities.models import Vulnerability
from ..core.dependencies import get_current_user, project_access_q, is_primary_company_owner
from ..services.scope_authorization import ScopeAuthorizationError, require_authorized_target
from ..services.authorization_guard import current_asset_authorization
from ..services.offensive_validation import ENGINE as OFFENSIVE_ENGINE
from ..services.offensive_validation import _authorization_scope_url, _candidate_url
from ..tasks.finding_validation import validate_finding_e2e
from ..tasks.nmap_finding_validation import validate_nmap_finding_e2e
from ..tasks.offensive_validation_tasks import validate_offensive_finding

router = APIRouter()

@sync_to_async
def _employee_may_validate(user_id: str, scan_type: str) -> bool:
    from django_project.users.models import User
    actor = User.objects.filter(pk=user_id, is_active=True).first()
    return bool(actor and actor.can_scan_type(scan_type))


def _visible_validation_runs(user_id: str):
    """Scope linked runs to current project access, not historical run ownership."""
    from django.db.models import Q
    runs = ValidationRun.objects.all()
    if is_primary_company_owner(user_id):
        return runs.filter(Q(user_id=user_id) | Q(finding__project__isnull=False)).distinct()
    return runs.filter(user_id=user_id).filter(
        Q(finding__isnull=True)
        | project_access_q(user_id, relation='finding__project')
    ).distinct()


ALLOWED_TYPES = {'url', 'ip', 'api'}
ALLOWED_PROFILES = {'quick', 'full', 'custom'}
OFFENSIVE_PROFILES = {'quick', 'standard', 'full'}


class ValidationCreate(BaseModel):
    target_type: str = Field(description='url | ip | api')
    target_value: str
    profile: str = 'full'
    engines: List[str] = Field(default_factory=lambda: ['nmap'])
    scope: Optional[str] = None
    include_subdomains: bool = False
    duration_minutes: int = 60
    rate_limit: int = 5
    extra: dict = Field(default_factory=dict)
    finding_id: Optional[UUID] = None


class OffensiveValidationCreate(BaseModel):
    finding_id: UUID
    profile: str = 'standard'


class ValidationOut(BaseModel):
    id: str
    finding_id: Optional[str] = None
    target_type: str
    target_value: str
    profile: str
    engines: List[str]
    scope: str
    status: str
    progress: int
    current_phase: str
    created_at: str
    audit_note: str
    authorization_decision_id: Optional[str] = None
    celery_task_id: Optional[str] = None
    completed_at: Optional[str] = None


class ValidationResultOut(BaseModel):
    id: str
    finding_id: Optional[str]
    status: str
    progress: int
    current_phase: str
    celery_task_id: str
    result: dict[str, Any]
    error_message: str
    created_at: str
    completed_at: Optional[str] = None


class ValidationEvidenceOut(BaseModel):
    id: str
    finding_id: Optional[str]
    source: str
    evidence_type: str
    sha256: str
    metadata: dict[str, Any]
    collected_at: str


@sync_to_async
def _serialize(v: ValidationRun):
    return ValidationOut(
        id=str(v.id),
        finding_id=str(v.finding_id) if v.finding_id else None,
        target_type=v.target_type, target_value=v.target_value,
        profile=v.profile, engines=v.engines, scope=v.scope, status=v.status,
        progress=v.progress, current_phase=v.current_phase,
        created_at=v.created_at.isoformat(),
        audit_note=f'Scope={v.scope} authorized={v.authorized} finding_id={v.finding_id or ""}',
        authorization_decision_id=str(v.authorization_decision_id) if v.authorization_decision_id else None,
        celery_task_id=v.celery_task_id or None,
        completed_at=v.completed_at.isoformat() if v.completed_at else None,
    )


@sync_to_async
def _get_finding(finding_id: UUID, user_id: str):
    return Vulnerability.objects.filter(id=finding_id).filter(
        project_access_q(user_id, relation="project")
    ).select_related('asset', 'scan').first()


@sync_to_async
def _create(body: ValidationCreate, user_id: str, finding: Optional[Vulnerability]):
    if not finding:
        raise ValueError('finding_id is required for real validation execution')
    if not finding.asset_id:
        raise ValueError('Finding must reference a persisted asset')
    decision, reason = current_asset_authorization(finding.asset, body.target_value)
    if decision is None:
        raise PermissionError(reason)
    v = ValidationRun.objects.create(
        user_id=user_id,
        finding=finding,
        target_type=body.target_type,
        target_value=body.target_value.strip(),
        scope=(body.scope or body.target_value).strip(),
        profile=body.profile,
        engines=body.engines,
        authorized=True,
        authorization_decision=decision,
    )
    source_engine = (finding.source_engine or '').strip().lower()
    task = validate_nmap_finding_e2e if source_engine == 'nmap' else validate_finding_e2e
    task_result = task.delay(str(v.id))
    v.celery_task_id = task_result.id
    v.save(update_fields=['celery_task_id'])
    return v


@sync_to_async
def _create_offensive(body: OffensiveValidationCreate, user_id: str, finding: Optional[Vulnerability]):
    if not finding:
        raise ValueError('finding_id is required for offensive validation')
    if not finding.asset_id or not finding.scan_id:
        raise ValueError('Finding must reference a persisted asset and scan')
    target_url = _candidate_url(finding)
    decision, reason = current_asset_authorization(finding.asset, target_url)
    if decision is None:
        raise PermissionError(reason)
    if _authorization_scope_url(target_url) != _authorization_scope_url(decision.target_snapshot):
        raise PermissionError('Finding target does not match the current authorized asset endpoint')
    v = ValidationRun.objects.create(
        user_id=user_id,
        finding=finding,
        target_type='url',
        target_value=decision.target_snapshot,
        scope=str(finding.project_id),
        profile=body.profile,
        engines=[OFFENSIVE_ENGINE],
        authorized=True,
        authorization_decision=decision,
        current_phase='queued',
    )
    task_result = validate_offensive_finding.delay(str(v.id))
    v.celery_task_id = task_result.id
    v.save(update_fields=['celery_task_id'])
    v.refresh_from_db()
    return v


@router.post('/validations', response_model=ValidationOut, status_code=201)
async def create_validation(body: ValidationCreate, user=Depends(get_current_user)):
    if body.target_type not in ALLOWED_TYPES:
        raise HTTPException(status_code=400, detail=f'target_type must be one of {sorted(ALLOWED_TYPES)}')
    if not await _employee_may_validate(str(user.get('user_id')), body.target_type):
        raise HTTPException(status_code=403, detail='This validation type is not enabled for your account.')
    if body.profile not in ALLOWED_PROFILES:
        raise HTTPException(status_code=400, detail=f'profile must be one of {sorted(ALLOWED_PROFILES)}')
    target = (body.scope or body.target_value).strip()
    if not target:
        raise HTTPException(status_code=400, detail='target_value is required')
    if not body.finding_id:
        raise HTTPException(status_code=400, detail='finding_id is required for real validation execution')

    user_id = str(user.get('user_id'))
    finding = await _get_finding(body.finding_id, user_id)
    if not finding:
        raise HTTPException(status_code=404, detail='Finding not found')
    source_engine = (finding.source_engine or '').strip().lower()
    if source_engine not in {'nmap', 'nuclei'}:
        raise HTTPException(status_code=400, detail=f'Finding source engine is not supported for validation: {source_engine}')
    if len(body.engines) != 1 or body.engines[0].lower() != source_engine:
        raise HTTPException(status_code=400, detail=f'Finding validation engine must be {source_engine}')
    if body.engines[0].lower() == 'nuclei':
        asset_url = ((finding.asset.configuration or {}).get('url') if finding.asset else None)
        if not asset_url:
            raise HTTPException(status_code=400, detail='Finding asset has no URL for Nuclei validation')
        if body.target_value.strip() != asset_url.strip():
            raise HTTPException(status_code=400, detail='Finding validation target must exactly match the finding asset URL')
    else:
        asset_host = ((finding.asset.configuration or {}).get('host') or (finding.asset.configuration or {}).get('ip') or (finding.asset.configuration or {}).get('domain')) if finding.asset else None
        if not asset_host:
            raise HTTPException(status_code=400, detail='Finding asset has no host/ip/domain for Nmap validation')
        if body.target_value.strip() != str(asset_host).strip():
            raise HTTPException(status_code=400, detail='Finding validation target must exactly match the finding asset host')

    try:
        require_authorized_target(target)
    except ScopeAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    try:
        validation = await _create(body, user_id, finding)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _serialize(validation)


@router.post('/validations/offensive', response_model=ValidationOut, status_code=201)
async def create_offensive_validation(body: OffensiveValidationCreate, user=Depends(get_current_user)):
    if body.profile not in OFFENSIVE_PROFILES:
        raise HTTPException(status_code=400, detail=f'profile must be one of {sorted(OFFENSIVE_PROFILES)}')
    user_id = str(user.get('user_id'))
    if not await _employee_may_validate(user_id, 'url'):
        raise HTTPException(status_code=403, detail='URL validation is not enabled for your account.')
    finding = await _get_finding(body.finding_id, user_id)
    if not finding:
        raise HTTPException(status_code=404, detail='Finding not found')
    try:
        target_url = _candidate_url(finding)
        require_authorized_target(_authorization_scope_url(target_url), url=True)
        validation = await _create_offensive(body, user_id, finding)
    except ScopeAuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await _serialize(validation)


@sync_to_async
def _list(user_id: str, limit: int):
    return list(_visible_validation_runs(user_id).order_by('-created_at')[:limit])


@router.get('/validations', response_model=List[ValidationOut])
async def list_validations(limit: int = Query(20, le=100), user=Depends(get_current_user)):
    return [await _serialize(v) for v in await _list(str(user.get('user_id')), int(limit))]


@sync_to_async
def _get(vid: UUID, user_id: str):
    return _visible_validation_runs(user_id).filter(id=vid).first()


@sync_to_async
def _get_result(vid: UUID, user_id: str):
    v = _visible_validation_runs(user_id).filter(id=vid).first()
    if not v:
        return None
    return ValidationResultOut(
        id=str(v.id),
        finding_id=str(v.finding_id) if v.finding_id else None,
        status=v.status,
        progress=v.progress,
        current_phase=v.current_phase,
        celery_task_id=v.celery_task_id or '',
        result=v.result if isinstance(v.result, dict) else {},
        error_message=v.error_message or '',
        created_at=v.created_at.isoformat(),
        completed_at=v.completed_at.isoformat() if v.completed_at else None,
    )


@sync_to_async
def _get_validation_evidence(vid: UUID, user_id: str, limit: int):
    v = _visible_validation_runs(user_id).filter(id=vid).first()
    if not v:
        return None
    rows = []
    for evidence in Evidence.objects.filter(finding_id=v.finding_id).order_by('-collected_at')[:200]:
        metadata = evidence.metadata if isinstance(evidence.metadata, dict) else {}
        metadata_validation_id = metadata.get('validation_run_id') or metadata.get('validation_id')
        if str(metadata_validation_id or '') != str(v.id):
            continue
        rows.append(ValidationEvidenceOut(
            id=str(evidence.id),
            finding_id=str(evidence.finding_id) if evidence.finding_id else None,
            source=evidence.source,
            evidence_type=evidence.evidence_type,
            sha256=evidence.sha256,
            metadata=metadata,
            collected_at=evidence.collected_at.isoformat(),
        ))
        if len(rows) >= limit:
            break
    return rows


@router.get('/validations/{vid}', response_model=ValidationOut)
async def get_validation(vid: UUID, user=Depends(get_current_user)):
    v = await _get(vid, str(user.get('user_id')))
    if not v:
        raise HTTPException(status_code=404, detail='Validation not found')
    return await _serialize(v)


@router.get('/validations/{vid}/result', response_model=ValidationResultOut)
async def get_validation_result(vid: UUID, user=Depends(get_current_user)):
    result = await _get_result(vid, str(user.get('user_id')))
    if not result:
        raise HTTPException(status_code=404, detail='Validation not found')
    return result


def _finding_payload(finding: Vulnerability, evidence_ids: list[str]) -> dict[str, Any]:
    asset = finding.asset
    configuration = asset.configuration if asset and isinstance(asset.configuration, dict) else {}
    asset_identity = next(
        (str(configuration[key]).strip() for key in ('url', 'ip', 'host', 'domain', 'cidr', 'path')
         if configuration.get(key) and str(configuration[key]).strip()),
        asset.name if asset else '',
    )
    return {
        'id': str(finding.id),
        'title': finding.title,
        'description': finding.description,
        'impact': (finding.raw_data or {}).get('impact', '') if isinstance(finding.raw_data, dict) else '',
        'category': finding.category,
        'cwe': finding.cwe_id,
        'cvss': finding.cvss_score,
        'severity': finding.severity,
        'status': finding.status,
        'confidence': finding.confidence,
        'asset': asset_identity,
        'evidence_ids': evidence_ids,
        'remediation': finding.remediation,
    }


def _validation_workspace(v: ValidationRun) -> dict[str, Any]:
    result = v.result if isinstance(v.result, dict) else {}
    # Only a completed run may present the current finding as its outcome.
    # True and completed legacy results without the marker preserve the
    # documented presentation. Evidence remains tied to the attempt even when
    # the result is negative, queued, or failed and has no finding display.
    source_finding = v.finding
    finding = (
        source_finding
        if v.status == ValidationRun.Status.COMPLETED and result.get('finding_present') is not False
        else None
    )
    evidence = []
    if source_finding:
        for item in Evidence.objects.filter(finding_id=source_finding.id).order_by('-collected_at')[:200]:
            metadata = item.metadata if isinstance(item.metadata, dict) else {}
            if str(metadata.get('validation_run_id') or metadata.get('validation_id') or '') == str(v.id):
                evidence.append(item)
    findings = [_finding_payload(finding, [str(item.id) for item in evidence])] if finding else []
    severity_counts = {finding.severity: 1} if finding else {}
    assets = []
    if finding and finding.asset:
        asset = finding.asset
        configuration = asset.configuration if isinstance(asset.configuration, dict) else {}
        assets.append({
            'id': str(asset.id), 'name': asset.name, 'type': asset.type,
            'ip': configuration.get('ip') or configuration.get('host') or configuration.get('url') or '',
            'services': configuration.get('services') if isinstance(configuration.get('services'), list) else [],
        })
    controls = []
    if finding and finding.remediation.strip():
        controls.append({
            'id': f'remediation-{finding.id}',
            'title': f'Remediate: {finding.title}',
            'remediation': finding.remediation,
            'priority': 'P1' if finding.severity in {'critical', 'high'} else 'P2',
            'verification': f'Run an authorized re-validation and compare the recorded result for validation {v.id}.',
            'finding_ids': [str(finding.id)],
        })
    return {
        'overview': {
            'risk_score': finding.risk_score if finding else 0,
            'findings_count': len(findings),
            'assets_count': len(assets),
            'evidence_count': len(evidence),
            'severity_counts': severity_counts,
            'engines_executed': len(v.engines or []),
            'validation_summary': f'{v.status}; progress {v.progress}%; phase {v.current_phase}',
        },
        'assets': assets,
        'findings': findings,
        'controls': controls,
        'result': result,
    }


@sync_to_async
def _get_workspace(vid: UUID, user_id: str):
    validation = _visible_validation_runs(user_id).select_related('finding__asset').filter(id=vid).first()
    return _validation_workspace(validation) if validation else None


@sync_to_async
def _get_workspace_findings(vid: UUID, user_id: str, severity: str, query: str):
    validation = _visible_validation_runs(user_id).select_related('finding__asset').filter(id=vid).first()
    if not validation:
        return None
    workspace = _validation_workspace(validation)
    severity = severity.strip().lower()
    query = query.strip().lower()
    items = [
        item for item in workspace['findings']
        if (not severity or item['severity'].lower() == severity)
        and (not query or query in ' '.join(str(item.get(key) or '') for key in ('title', 'asset', 'category')).lower())
    ]
    return {'items': items}


@router.get('/validations/{vid}/results')
async def get_validation_workspace(vid: UUID, user=Depends(get_current_user)):
    workspace = await _get_workspace(vid, str(user.get('user_id')))
    if workspace is None:
        raise HTTPException(status_code=404, detail='Validation not found')
    return workspace


@router.get('/validations/{vid}/findings')
async def get_validation_findings(
    vid: UUID,
    severity: str = '',
    q: str = '',
    user=Depends(get_current_user),
):
    result = await _get_workspace_findings(vid, str(user.get('user_id')), severity, q)
    if result is None:
        raise HTTPException(status_code=404, detail='Validation not found')
    return result


@router.get('/validations/{vid}/evidence', response_model=List[ValidationEvidenceOut])
async def get_validation_evidence(vid: UUID, limit: int = Query(50, le=100), user=Depends(get_current_user)):
    limit_value = limit if isinstance(limit, int) else 50
    evidence = await _get_validation_evidence(vid, str(user.get('user_id')), int(limit_value))
    if evidence is None:
        raise HTTPException(status_code=404, detail='Validation not found')
    return evidence


@router.get('/validations/{vid}/progress')
async def get_validation_progress(vid: UUID, user=Depends(get_current_user)):
    v = await _get(vid, str(user.get('user_id')))
    if not v:
        raise HTTPException(status_code=404, detail='Validation not found')
    return {
        'id': str(v.id), 'finding_id': str(v.finding_id) if v.finding_id else None,
        'status': v.status, 'progress': v.progress,
        'current_phase': v.current_phase, 'celery_task_id': v.celery_task_id,
        'created_at': v.created_at.isoformat(),
        'completed_at': v.completed_at.isoformat() if v.completed_at else None,
        'error_message': v.error_message,
    }


@sync_to_async
def _cancel(vid: UUID, user_id: str):
    visible = _visible_validation_runs(user_id).filter(id=vid).first()
    if visible is None:
        return None
    # Obtain a dedicated row lock, avoiding SELECT FOR UPDATE + DISTINCT
    # on the company-owner visibility queryset (invalid on PostgreSQL).
    with transaction.atomic():
        v = ValidationRun.objects.select_for_update().get(pk=visible.pk)
        if v.status in {ValidationRun.Status.COMPLETED, ValidationRun.Status.FAILED, ValidationRun.Status.CANCELLED}:
            return v
        v.status = ValidationRun.Status.CANCELLED
        v.progress = 100
        v.current_phase = 'cancelled'
        v.save(update_fields=['status', 'progress', 'current_phase'])
        revoke_task_id = v.celery_task_id
    # Do not hold the database lock while calling the Celery control plane.
    if revoke_task_id:
        from celery.result import AsyncResult
        AsyncResult(revoke_task_id).revoke(terminate=False)
    return v


@router.post('/validations/{vid}/cancel', response_model=ValidationOut)
async def cancel_validation(vid: UUID, user=Depends(get_current_user)):
    v = await _cancel(vid, str(user.get('user_id')))
    if not v:
        raise HTTPException(status_code=404, detail='Validation not found')
    return await _serialize(v)

from __future__ import annotations

import os
from ipaddress import ip_address
from datetime import datetime, timezone
from typing import List, Literal, Optional
from uuid import UUID

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'django_project.settings')
import django
django.setup()

from asgiref.sync import sync_to_async
from django.db import transaction
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field

from django_project.evidence.models import Evidence, FindingConfirmation, ValidationRun
from django_project.vulnerabilities.models import Vulnerability, VulnerabilityNote
from ..contracts.governed_actions import GovernedActionRequestView
from ..core.dependencies import get_current_user, project_access_q, require_permission
from django_project.users.models import Permission
from .governed_action_execution import translate_governed_action_error
from ..services.finding_confirmation import list_confirmations
from ..services.governed_action_executor import execute_governed_action
from ..services.governed_action_requests import create_governed_action_request, governed_action_request_view
from ..services.remediation_lifecycle import RemediationState, get_state, verify_validation

router = APIRouter()


class VulnerabilityResponse(BaseModel):
    id: str
    scan_id: str
    project_id: str
    asset_id: Optional[str] = None
    asset_name: Optional[str] = None
    asset_target: Optional[str] = None
    observation_ip: Optional[str] = None
    source_engine: str = ''
    title: str
    description: str
    severity: str
    status: str
    confidence: str
    cvss_score: float
    risk_score: float
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    code_snippet: Optional[str] = None
    remediation: str
    assigned_to: Optional[str] = None
    version: int
    created_at: str
    updated_at: str


class VulnerabilityUpdate(BaseModel):
    status: Optional[str] = None
    assigned_to: Optional[str] = None
    remediation: Optional[str] = None


class FindingConfirmationCreate(BaseModel):
    model_config = ConfigDict(extra='forbid')

    validation_id: UUID
    verdict: Literal['confirmed', 'false_positive']
    rationale: str = Field(min_length=3, max_length=2000)
    expected_version: int = Field(ge=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class FindingCloseRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')

    expected_version: int = Field(ge=1)
    idempotency_key: str = Field(min_length=1, max_length=128)


class FindingConfirmationResponse(BaseModel):
    id: str
    finding_id: str
    validation_id: str
    evidence_id: str
    authorization_decision_id: str
    verdict: str
    finding_present: bool
    policy_version: str
    evidence_sha256: str
    result_sha256: str
    rationale: str
    created_by: str
    created_at: str
    replayed: bool = False


class GovernedStatusMutationError(ValueError):
    pass


_GOVERNED_STATUS_MUTATIONS = {
    Vulnerability.Status.CONFIRMED,
    Vulnerability.Status.FALSE_POSITIVE,
    Vulnerability.Status.FIXED,
    Vulnerability.Status.ACCEPTED_RISK,
    Vulnerability.Status.WONT_FIX,
    Vulnerability.Status.DUPLICATE,
}


def _reject_direct_governed_status(status: Optional[str]) -> None:
    if status not in _GOVERNED_STATUS_MUTATIONS:
        return
    if status in {Vulnerability.Status.CONFIRMED, Vulnerability.Status.FALSE_POSITIVE}:
        raise GovernedStatusMutationError(
            'confirmed/false_positive are governed finding verdicts; use a governed finding action.'
        )
    if status in {
        Vulnerability.Status.ACCEPTED_RISK,
        Vulnerability.Status.WONT_FIX,
        Vulnerability.Status.DUPLICATE,
    }:
        raise GovernedStatusMutationError(
            'accepted_risk/wont_fix/duplicate are governed finding dispositions; '
            'use the governed disposition workflow with immutable tenant/risk lineage.'
        )
    raise GovernedStatusMutationError(
        'fixed is governed by remediation verification followed by governed independent closure.'
    )


def _request_ip(request: Request) -> str:
    value = str(request.client.host if request.client else '').strip()
    return value if value.count('.') == 3 else '127.0.0.1'


def _serialize_confirmation(
    confirmation: FindingConfirmation,
    *,
    replayed: bool = False,
) -> FindingConfirmationResponse:
    return FindingConfirmationResponse(
        id=str(confirmation.id),
        finding_id=str(confirmation.finding_id),
        validation_id=str(confirmation.validation_run_id),
        evidence_id=str(confirmation.evidence_id),
        authorization_decision_id=str(confirmation.authorization_decision_id),
        verdict=confirmation.verdict,
        finding_present=confirmation.finding_present,
        policy_version=confirmation.policy_version,
        evidence_sha256=confirmation.evidence_sha256,
        result_sha256=confirmation.result_sha256,
        rationale=confirmation.rationale,
        created_by=str(confirmation.created_by_id),
        created_at=confirmation.created_at.astimezone(timezone.utc).isoformat(),
        replayed=replayed,
    )


def _safe_observation_ip(raw_data: object) -> Optional[str]:
    """Expose only a syntactically valid IP from saved per-service observations."""
    record = raw_data if isinstance(raw_data, dict) else {}
    candidate = record.get('ip') or record.get('observation_ip')
    if not candidate:
        return None
    try:
        return str(ip_address(str(candidate)))
    except ValueError:
        return None


@sync_to_async
def _serialize(vulnerability: Vulnerability) -> VulnerabilityResponse:
    config = (vulnerability.asset.configuration or {}) if vulnerability.asset else {}
    source_engine = (vulnerability.source_engine or '').strip().lower()
    asset_target = None
    if source_engine == 'nuclei':
        asset_target = config.get('url')
    else:
        asset_target = config.get('host') or config.get('ip') or config.get('domain') or vulnerability.url or None

    observation_ip = _safe_observation_ip(vulnerability.raw_data)

    return VulnerabilityResponse(
        id=str(vulnerability.id), scan_id=str(vulnerability.scan_id), project_id=str(vulnerability.project_id),
        asset_id=str(vulnerability.asset_id) if vulnerability.asset_id else None,
        asset_name=vulnerability.asset.name if vulnerability.asset else None,
        asset_target=str(asset_target) if asset_target else None,
        observation_ip=observation_ip,
        source_engine=source_engine, title=vulnerability.title, description=vulnerability.description,
        severity=vulnerability.severity, status=vulnerability.status, confidence=vulnerability.confidence,
        cvss_score=vulnerability.cvss_score, risk_score=vulnerability.risk_score,
        file_path=vulnerability.file_path or None, line_start=vulnerability.line_start, line_end=vulnerability.line_end,
        code_snippet=vulnerability.code_snippet or None, remediation=vulnerability.remediation,
        assigned_to=str(vulnerability.assigned_to_id) if vulnerability.assigned_to_id else None,
        version=int(vulnerability.version),
        created_at=vulnerability.created_at.astimezone(timezone.utc).isoformat(),
        updated_at=vulnerability.updated_at.astimezone(timezone.utc).isoformat(),
    )


@sync_to_async
def _list_vulnerabilities(user_id: str, project_id: Optional[str], scan_id: Optional[str], severity: Optional[str], status: Optional[str], assigned_to: Optional[str], search: Optional[str], limit: int, offset: int):
    qs = Vulnerability.objects.filter(project_access_q(user_id, relation='project'))
    qs = qs.select_related('scan', 'project', 'asset', 'assigned_to').distinct()
    if project_id: qs = qs.filter(project_id=project_id)
    if scan_id: qs = qs.filter(scan_id=scan_id)
    if severity: qs = qs.filter(severity=severity)
    if status: qs = qs.filter(status=status)
    if assigned_to: qs = qs.filter(assigned_to_id=assigned_to)
    if search:
        from django.db.models import Q
        qs = qs.filter(Q(title__icontains=search) | Q(description__icontains=search) | Q(url__icontains=search))
    return list(qs.order_by('-created_at')[offset:offset + limit])


@router.get('/', response_model=List[VulnerabilityResponse])
async def list_vulnerabilities(project_id: Optional[str] = None, scan_id: Optional[str] = None, severity: Optional[str] = None, status: Optional[str] = None, assigned_to: Optional[str] = None, search: Optional[str] = None, limit: int = Query(50, le=200), offset: int = Query(0, ge=0), user=Depends(require_permission(Permission.VULN_READ))):
    items = await _list_vulnerabilities(str(user.get('user_id')), project_id, scan_id, severity, status, assigned_to, search, limit, offset)
    return [await _serialize(item) for item in items]


@sync_to_async
def _get_vulnerability(vuln_id: UUID, user_id: str):
    return Vulnerability.objects.select_related('scan', 'project', 'asset', 'assigned_to').filter(id=vuln_id).filter(project_access_q(user_id, relation='project')).first()


@router.get('/{vuln_id}', response_model=VulnerabilityResponse)
async def get_vulnerability(vuln_id: UUID, user=Depends(require_permission(Permission.VULN_READ))):
    vulnerability = await _get_vulnerability(vuln_id, str(user.get('user_id')))
    if not vulnerability: raise HTTPException(status_code=404, detail='Vulnerability not found')
    return await _serialize(vulnerability)


def _require_vuln_permission(user_id: str, permission: str) -> None:
    from django_project.users.models import User
    user = User.objects.filter(pk=user_id, is_active=True).first()
    if not user or not user.has_permission(permission):
        raise HTTPException(status_code=403, detail=f'Permission required: {permission}')


@sync_to_async
def _update_vulnerability(vuln_id: UUID, user_id: str, update: VulnerabilityUpdate):
    vulnerability = Vulnerability.objects.filter(id=vuln_id).filter(project_access_q(user_id, relation='project')).first()
    if not vulnerability: return None
    if update.status is not None:
        _require_vuln_permission(user_id, Permission.VULN_CHANGE_STATUS)
        allowed = {choice.value for choice in Vulnerability.Status}
        if update.status not in allowed: raise ValueError(f'invalid vulnerability status: {update.status}')
        _reject_direct_governed_status(update.status)
        vulnerability.status = update.status
    if update.assigned_to is not None:
        _require_vuln_permission(user_id, Permission.VULN_ASSIGN)
        from django.contrib.auth import get_user_model
        from django_project.projects.models import ProjectMembership
        assignee = get_user_model().objects.filter(pk=update.assigned_to, is_active=True).first()
        if not assignee: raise ValueError('assigned_to user not found')
        project = vulnerability.project
        is_project_owner = str(project.owner_id) == str(assignee.id)
        is_project_member = ProjectMembership.objects.filter(project=project, user=assignee).exists()
        if not is_project_owner and not is_project_member:
            raise ValueError('assigned_to must be an active member of the project or its owner')
        vulnerability.assigned_to = assignee; vulnerability.assigned_at = datetime.now(timezone.utc)
    if update.remediation is not None:
        _require_vuln_permission(user_id, Permission.VULN_UPDATE)
        vulnerability.remediation = update.remediation
    vulnerability.save(update_fields=['status', 'assigned_to', 'assigned_at', 'remediation', 'updated_at'])
    return vulnerability


@router.patch('/{vuln_id}', response_model=VulnerabilityResponse)
async def update_vulnerability(vuln_id: UUID, update: VulnerabilityUpdate, user=Depends(get_current_user)):
    try: vulnerability = await _update_vulnerability(vuln_id, str(user.get('user_id')), update)
    except GovernedStatusMutationError as exc: raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc: raise HTTPException(status_code=400, detail=str(exc)) from exc
    if not vulnerability: raise HTTPException(status_code=404, detail='Vulnerability not found')
    return await _serialize(vulnerability)


@sync_to_async
def _add_note(vuln_id: UUID, user_id: str, content: str, is_private: bool):
    vulnerability = Vulnerability.objects.filter(id=vuln_id).filter(project_access_q(user_id, relation='project')).first()
    return VulnerabilityNote.objects.create(vulnerability=vulnerability, author_id=user_id, content=content, is_private=is_private) if vulnerability else None


@router.post('/{vuln_id}/notes')
async def add_note(vuln_id: UUID, content: str, is_private: bool = False, user=Depends(require_permission(Permission.VULN_ADD_NOTE))):
    if not content.strip(): raise HTTPException(status_code=400, detail='content is required')
    note = await _add_note(vuln_id, str(user.get('user_id')), content.strip(), is_private)
    if not note: raise HTTPException(status_code=404, detail='Vulnerability not found')
    return {'id': str(note.id), 'vulnerability_id': str(vuln_id), 'content': note.content, 'is_private': note.is_private, 'created_at': note.created_at.astimezone(timezone.utc).isoformat()}


@sync_to_async
def _get_evidences(vuln_id: UUID, user_id: str):
    vulnerability = Vulnerability.objects.filter(id=vuln_id).filter(project_access_q(user_id, relation='project')).first()
    return (vulnerability, list(Evidence.objects.filter(finding=vulnerability).order_by('-collected_at'))) if vulnerability else (None, [])


@router.get('/{vuln_id}/evidences')
async def get_evidences(vuln_id: UUID, user=Depends(require_permission(Permission.VULN_READ))):
    vulnerability, evidences = await _get_evidences(vuln_id, str(user.get('user_id')))
    if not vulnerability: raise HTTPException(status_code=404, detail='Vulnerability not found')
    return [{'id': str(e.id), 'scan_id': str(e.scan_id) if e.scan_id else None, 'asset_id': str(e.asset_id) if e.asset_id else None, 'finding_id': str(e.finding_id) if e.finding_id else None, 'source': e.source, 'evidence_type': e.evidence_type, 'sha256': e.sha256, 'metadata': e.metadata, 'collected_at': e.collected_at.astimezone(timezone.utc).isoformat()} for e in evidences]


@router.post('/{vuln_id}/confirmations', response_model=FindingConfirmationResponse | GovernedActionRequestView, status_code=201)
async def create_finding_confirmation(
    vuln_id: UUID,
    body: FindingConfirmationCreate,
    request: Request,
    response: Response,
    user=Depends(get_current_user),
):
    user_id = str(user.get('user_id'))
    vulnerability = await _get_vulnerability(vuln_id, user_id)
    if not vulnerability:
        raise HTTPException(status_code=404, detail='Vulnerability not found')
    if body.verdict == 'false_positive':
        try:
            proposal = await sync_to_async(create_governed_action_request, thread_sensitive=True)(
                action_id='finding.false_positive',
                project_id=str(vulnerability.project_id),
                requested_by_id=user_id,
                entity_type='finding',
                entity_id=str(vuln_id),
                expected_version=body.expected_version,
                idempotency_key=body.idempotency_key,
                parameters={'validation_id': str(body.validation_id), 'rationale': body.rationale},
            )
        except Exception as exc:  # noqa: BLE001
            translate_governed_action_error(exc)
        response.status_code = 202
        return GovernedActionRequestView(**governed_action_request_view(proposal))

    try:
        result = await sync_to_async(execute_governed_action, thread_sensitive=True)(
            action_id='finding.confirm',
            project_id=str(vulnerability.project_id),
            actor_id=user_id,
            entity_type='finding',
            entity_id=str(vuln_id),
            expected_version=body.expected_version,
            idempotency_key=body.idempotency_key,
            parameters={'validation_id': str(body.validation_id), 'rationale': body.rationale},
            ip_address=_request_ip(request),
            user_agent=request.headers.get('user-agent', ''),
            session_id=request.cookies.get('sessionid', ''),
        )
    except Exception as exc:  # noqa: BLE001
        translate_governed_action_error(exc)

    confirmation_id = str(result.execution.result_payload.get('confirmation_id') or '')
    confirmation = await sync_to_async(
        FindingConfirmation.objects.select_related('validation_run', 'evidence', 'authorization_decision', 'created_by').get,
        thread_sensitive=True,
    )(pk=confirmation_id)
    response.status_code = 200 if result.replayed else 201
    return _serialize_confirmation(confirmation, replayed=result.replayed)


@router.get('/{vuln_id}/confirmations', response_model=List[FindingConfirmationResponse])
async def get_finding_confirmations(vuln_id: UUID, user=Depends(require_permission(Permission.VULN_READ))):
    vulnerability = await _get_vulnerability(vuln_id, str(user.get('user_id')))
    if not vulnerability:
        raise HTTPException(status_code=404, detail='Vulnerability not found')
    rows = await sync_to_async(list_confirmations, thread_sensitive=True)(finding_id=vuln_id)
    return [_serialize_confirmation(row) for row in rows]


@sync_to_async
def _verify_fix(vuln_id: UUID, user_id: str):
    visible = Vulnerability.objects.filter(id=vuln_id).filter(project_access_q(user_id, relation='project')).first()
    if not visible:
        return None, None, 'Vulnerability not found'
    candidate = ValidationRun.objects.filter(finding=visible).order_by('-created_at', '-id').first()
    if candidate is None:
        return visible, None, 'Fix verification requires the latest finding-linked validation run.'

    with transaction.atomic():
        validation = ValidationRun.objects.select_for_update(of=('self',)).get(pk=candidate.id)
        vulnerability = Vulnerability.objects.select_for_update(of=('self',)).get(pk=visible.id)
        if str(validation.user_id) != str(user_id):
            return vulnerability, validation, 'Only the actor who performed the latest validation may mark its remediation proof verified.'
        if validation.status != ValidationRun.Status.COMPLETED or validation.authorized is not True:
            return vulnerability, validation, 'Fix verification requires the latest validation to be completed and authorized.'
        result = validation.result if isinstance(validation.result, dict) else {}
        if result.get('finding_present') is not False:
            return vulnerability, validation, 'The latest authorized validation still detects the finding; fix cannot be verified.'
        evidence_id = result.get('evidence_id')
        evidence = Evidence.objects.select_for_update(of=('self',)).filter(
            pk=evidence_id,
            finding=vulnerability,
            evidence_type='validation_output',
        ).first() if evidence_id else None
        if evidence is None:
            return vulnerability, validation, 'Completed validation has no linked validation evidence; verification is not trusted.'

        before_state = get_state(validation)
        before_validation_status = vulnerability.validation_status
        before_validated_at = vulnerability.validated_at
        before_validated_by = str(vulnerability.validated_by_id or '')
        before_count = int(vulnerability.verified_evidence_count or 0)
        try:
            validation = verify_validation(validation.id)
        except ValueError as exc:
            return vulnerability, validation, str(exc)

        vulnerability.refresh_from_db()
        target_validated_at = validation.completed_at or datetime.now(timezone.utc)
        target_count = vulnerability.evidence_records.filter(
            evidence_type='validation_output',
            metadata__finding_present=False,
        ).count()
        changed = (
            before_state != get_state(validation)
            or before_validation_status != 'verified'
            or before_validated_at != target_validated_at
            or before_validated_by != str(user_id)
            or before_count != target_count
        )
        vulnerability.validation_status = 'verified'
        vulnerability.validated_at = target_validated_at
        vulnerability.validated_by_id = user_id
        vulnerability.verified_evidence_count = target_count
        update_fields = ['validation_status', 'validated_at', 'validated_by', 'verified_evidence_count', 'updated_at']
        if changed:
            vulnerability.version = int(vulnerability.version) + 1
            update_fields.append('version')
        vulnerability.save(update_fields=update_fields)
        return vulnerability, validation, None


@router.post('/{vuln_id}/verify')
async def verify_fix(vuln_id: UUID, user=Depends(get_current_user)):
    vulnerability, validation, error = await _verify_fix(vuln_id, str(user.get('user_id')))
    if not vulnerability: raise HTTPException(status_code=404, detail=error or 'Vulnerability not found')
    if error: raise HTTPException(status_code=409, detail=error)
    return {
        'status': 'verified',
        'remediation_state': RemediationState.VERIFIED,
        'vulnerability_id': str(vulnerability.id),
        'validation_id': str(validation.id),
        'verified_evidence_count': vulnerability.verified_evidence_count,
        'validated_at': vulnerability.validated_at.astimezone(timezone.utc).isoformat() if vulnerability.validated_at else None,
        'version': vulnerability.version,
    }


@router.post('/{vuln_id}/close')
async def close_vulnerability(
    vuln_id: UUID,
    body: FindingCloseRequest,
    request: Request,
    user=Depends(get_current_user),
):
    user_id = str(user.get('user_id'))
    vulnerability = await _get_vulnerability(vuln_id, user_id)
    if not vulnerability:
        raise HTTPException(status_code=404, detail='Vulnerability not found')
    try:
        result = await sync_to_async(execute_governed_action, thread_sensitive=True)(
            action_id='finding.close',
            project_id=str(vulnerability.project_id),
            actor_id=user_id,
            entity_type='finding',
            entity_id=str(vuln_id),
            expected_version=body.expected_version,
            idempotency_key=body.idempotency_key,
            parameters={},
            ip_address=_request_ip(request),
            user_agent=request.headers.get('user-agent', ''),
            session_id=request.cookies.get('sessionid', ''),
        )
    except Exception as exc:  # noqa: BLE001
        translate_governed_action_error(exc)

    payload = result.execution.result_payload
    return {
        'status': payload.get('status'),
        'vulnerability_id': str(vuln_id),
        'validation_id': payload.get('validation_id'),
        'closed': payload.get('status') == Vulnerability.Status.FIXED,
        'version': payload.get('version'),
        'execution_id': str(result.execution.id),
        'replayed': result.replayed,
    }


@sync_to_async
def _bulk_update(vuln_ids: List[str], user_id: str, update: VulnerabilityUpdate):
    allowed = {choice.value for choice in Vulnerability.Status}
    if update.status is not None and update.status not in allowed: raise ValueError(f'invalid vulnerability status: {update.status}')
    _reject_direct_governed_status(update.status)
    qs = Vulnerability.objects.filter(id__in=vuln_ids).filter(project_access_q(user_id, relation='project')).distinct(); values={}
    if update.status is not None:
        _require_vuln_permission(user_id, Permission.VULN_CHANGE_STATUS)
        values['status']=update.status
    if update.remediation is not None:
        _require_vuln_permission(user_id, Permission.VULN_UPDATE)
        values['remediation']=update.remediation
    if update.assigned_to is not None:
        _require_vuln_permission(user_id, Permission.VULN_ASSIGN)
        from django.contrib.auth import get_user_model
        from django_project.projects.models import ProjectMembership
        assignee = get_user_model().objects.filter(pk=update.assigned_to, is_active=True).first()
        if not assignee: raise ValueError('assigned_to user not found')
        project_ids = set(qs.values_list('project_id', flat=True))
        for project_id in project_ids:
            from django_project.projects.models import Project
            project = Project.objects.filter(pk=project_id).first()
            if project is None: continue
            is_project_owner = str(project.owner_id) == str(assignee.id)
            is_project_member = ProjectMembership.objects.filter(project=project, user=assignee).exists()
            if not is_project_owner and not is_project_member:
                raise ValueError('assigned_to must be an active member of the project or its owner')
        values['assigned_to_id'] = assignee.id
        values['assigned_at'] = datetime.now(timezone.utc)
    if values: values['updated_at']=datetime.now(timezone.utc); return qs.update(**values)
    return 0


@router.post('/bulk-update')
async def bulk_update(vuln_ids: List[str], update: VulnerabilityUpdate, user=Depends(get_current_user)):
    try: updated=await _bulk_update(vuln_ids,str(user.get('user_id')),update)
    except GovernedStatusMutationError as exc: raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc)) from exc
    return {'updated':updated}

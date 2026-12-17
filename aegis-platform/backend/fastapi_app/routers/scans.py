from datetime import timezone
from typing import List, Optional
import os
import time

from asgiref.sync import sync_to_async
from django.db import transaction
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'django_project.settings')
import django
django.setup()

from django_project.assets.models import Asset, AssetAuthorization
from django_project.projects.models import Project
from django_project.scans.models import Scan
from django_project.users.models import Permission
from ..core.dependencies import get_current_user, project_access_q, require_permission
from ..services.authorization_guard import asset_target
from ..services.governed_execution_contract import (
    GovernedExecutionDraft, _fingerprint, _normalized_optional_ref,
    finalize_governed_execution_contract,
)
from ..services.scope_authorization import ScopeAuthorizationError, require_authorized_target
from ..services.scan_orchestrator import (
    ENGINE_TASKS as _PRIMARY_SCAN_TASKS,
    run_nmap_scan, run_nuclei_scan, run_masscan_scan, run_semgrep_scan,
)

router = APIRouter()
require_scan_read = require_permission(Permission.SCAN_READ)
# A single task registry is shared by the manual scan router and orchestrator.
# Capability/Beat dispatchers retain their distinct governed execution contracts.
SUPPORTED_ENGINES = frozenset(_PRIMARY_SCAN_TASKS)


def _dispatch_primary_scan(scan_id: str, engine: str):
    task = _PRIMARY_SCAN_TASKS.get(engine)
    if task is None:
        raise HTTPException(status_code=400, detail='Unsupported scan engine')
    return task.delay(scan_id)


NETWORK_SCAN_TYPES = {Scan.Type.IP, Scan.Type.URL, Scan.Type.NETWORK}
PERSISTED_AUTH_SCAN_TYPES = NETWORK_SCAN_TYPES | {Scan.Type.CODE}


class ScanCreate(BaseModel):
    project_id: str
    name: str
    scan_type: str
    asset_id: Optional[str] = None
    engines: List[str] = Field(default_factory=lambda: ['nmap'])
    depth: str = 'standard'
    config: dict = Field(default_factory=dict)
    idempotency_key: Optional[str] = None


class ScanResponse(BaseModel):
    id: str
    project_id: str
    name: str
    scan_type: str
    status: str
    progress: int
    current_phase: str
    security_score: float
    risk_level: str
    findings_count: int
    created_at: str
    asset_id: Optional[str] = None
    authorization_decision_id: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None


@sync_to_async
def _serialize_scan(scan: Scan):
    return ScanResponse(
        id=str(scan.id), project_id=str(scan.project_id), name=scan.name,
        scan_type=scan.scan_type, status=scan.status, progress=round(scan.progress),
        current_phase=scan.current_phase, security_score=scan.security_score,
        risk_level=scan.risk_level or 'unknown', findings_count=scan.findings_count,
        created_at=scan.created_at.astimezone(timezone.utc).isoformat(),
        asset_id=str(scan.asset_id) if scan.asset_id else None,
        authorization_decision_id=str(scan.authorization_decision_id) if scan.authorization_decision_id else None,
        started_at=scan.started_at.astimezone(timezone.utc).isoformat() if scan.started_at else None,
        completed_at=scan.completed_at.astimezone(timezone.utc).isoformat() if scan.completed_at else None,
    )


@sync_to_async
def _list_scans(user_id: str, project_id: Optional[str], status: Optional[str], limit: int, offset: int):
    qs = Scan.objects.select_related('project').filter(
        project_access_q(user_id, relation="project")
    ).distinct().order_by('-created_at')
    if project_id:
        qs = qs.filter(project_id=project_id)
    if status:
        qs = qs.filter(status=status)
    return list(qs[offset:offset + limit])


def _request_target(scan: ScanCreate) -> Optional[str]:
    for key in ('target', 'host', 'ip', 'url', 'domain', 'cidr', 'repo_url', 'path'):
        value = scan.config.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def _bind_persisted_authorization(
    scan: ScanCreate,
    asset: Asset,
    requested_target: Optional[str],
) -> tuple[Asset, str, AssetAuthorization]:
    current_target = asset_target(asset)
    if not current_target:
        raise HTTPException(status_code=400, detail='Authorized asset has no executable target')
    if requested_target and requested_target != current_target:
        raise HTTPException(status_code=409, detail='Scan target must exactly match the authorized asset target')
    latest = (AssetAuthorization.objects.select_for_update().filter(asset=asset)
              .order_by('-created_at', '-id').first())
    if latest is None or latest.authorized is not True or not latest.is_currently_valid:
        raise HTTPException(status_code=403, detail='The asset has no currently valid authoritative authorization decision')
    if latest.asset_identity_snapshot != asset.id:
        raise HTTPException(status_code=403, detail='The authorization decision is not bound to the current asset identity')
    if latest.target_snapshot != current_target:
        raise HTTPException(status_code=409, detail='The authorized asset target no longer matches the authoritative authorization snapshot')
    if scan.scan_type in NETWORK_SCAN_TYPES:
        try:
            require_authorized_target(
                current_target,
                url=scan.scan_type == Scan.Type.URL,
                approved_target=latest.target_snapshot,
            )
        except ScopeAuthorizationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
    return asset, current_target, latest


@router.get('/', response_model=List[ScanResponse])
async def list_scans(project_id: Optional[str] = None, status: Optional[str] = None,
                     limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0),
                     user=Depends(require_scan_read)):
    return [await _serialize_scan(s) for s in await _list_scans(str(user.get('user_id')), project_id, status, limit, offset)]


def _create_scan_once(scan: ScanCreate, user_id: str, execution_draft: GovernedExecutionDraft | None = None):
    try:
        request_key = (
            _normalized_optional_ref('idempotency_key', scan.idempotency_key)
            if execution_draft is None else ''
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    from django_project.users.models import User as CompanyUser
    actor = CompanyUser.objects.filter(pk=user_id, is_active=True).first()
    if actor is None or not actor.can_scan_type(scan.scan_type):
        raise HTTPException(status_code=403, detail='This scan type is not enabled for your account.')
    with transaction.atomic():
        project = Project.objects.select_for_update(of=('self',)).filter(id=scan.project_id).filter(
            project_access_q(user_id)
        ).first()
        if not project:
            raise HTTPException(status_code=404, detail='Project not found or access denied')
        if execution_draft is not None and execution_draft.idempotency_key:
            existing = (
                Scan.objects.select_for_update()
                .filter(
                    project=project,
                    initiated_by_id=user_id,
                    execution_idempotency_key=execution_draft.idempotency_key,
                )
                .first()
            )
            if existing is not None:
                if existing.execution_idempotency_fingerprint != execution_draft.idempotency_fingerprint:
                    raise HTTPException(
                        status_code=409,
                        detail='Execution idempotency key is already bound to a different governed request',
                    )
                return existing, list(existing.engines or []), False
        engines = [e.strip().lower() for e in scan.engines if e.strip()] or ['nmap']
        if len(set(engines)) != len(engines):
            raise HTTPException(status_code=400, detail='Duplicate scanner engines are not allowed')
        if any(e not in SUPPORTED_ENGINES for e in engines):
            raise HTTPException(status_code=400, detail=f'Unsupported scanner engine. Allowed: {sorted(SUPPORTED_ENGINES)}')
        if len(engines) > 1:
            raise HTTPException(status_code=400, detail='A Scan currently executes exactly one real engine; create one Scan per engine to preserve execution isolation.')

        asset = None
        if scan.asset_id:
            asset = Asset.objects.select_for_update().filter(id=scan.asset_id, project=project).first()
            if not asset:
                raise HTTPException(status_code=404, detail='Asset not found')

        requested_target = _request_target(scan)
        authorization = None
        requires_persisted_authorization = scan.scan_type in PERSISTED_AUTH_SCAN_TYPES or engines[0] == 'semgrep'
        if requires_persisted_authorization:
            if asset is None:
                raise HTTPException(status_code=400, detail='Scanner execution requires an existing asset with an authoritative authorization decision')
            asset, target, authorization = _bind_persisted_authorization(scan, asset, requested_target)
        else:
            target = requested_target

        if engines[0] == 'nuclei':
            if not asset or not asset_target(asset) or asset.type not in {Asset.Type.WEBSITE, Asset.Type.API_ENDPOINT}:
                raise HTTPException(status_code=400, detail='Nuclei scans require a website/API asset with a URL target')
        if engines[0] == 'semgrep' and (not asset or not ((asset.configuration or {}).get('repo_url') or (asset.configuration or {}).get('path'))):
            raise HTTPException(status_code=400, detail='Semgrep scans require asset configuration.repo_url or configuration.path')

        execution_fields = {}
        if request_key:
            request_fingerprint = _fingerprint({
                'version': 'scan-request-v1',
                'actor_id': user_id,
                'project_id': str(project.id),
                'asset_id': str(asset.id) if asset else None,
                'authorization_id': str(authorization.id) if authorization else None,
                'name': scan.name,
                'scan_type': scan.scan_type,
                'engines': engines,
                'depth': scan.depth,
                'config': scan.config,
            })
            existing = Scan.objects.select_for_update().filter(
                project=project, initiated_by_id=user_id,
                execution_idempotency_key=request_key,
            ).first()
            if existing is not None:
                if existing.execution_idempotency_fingerprint != request_fingerprint:
                    raise HTTPException(
                        status_code=409,
                        detail='Execution idempotency key is already bound to a different scan request',
                    )
                return existing, list(existing.engines or []), False
            execution_fields = {
                'execution_idempotency_key': request_key,
                'execution_idempotency_fingerprint': request_fingerprint,
            }
        if execution_draft is not None:
            if authorization is None:
                raise HTTPException(
                    status_code=409,
                    detail='Governed capability execution requires an authoritative authorization decision',
                )
            envelope, contract_fingerprint = finalize_governed_execution_contract(
                execution_draft,
                authorization_id=str(authorization.id),
            )
            execution_fields = {
                'execution_contract': envelope,
                'execution_contract_fingerprint': contract_fingerprint,
                'execution_idempotency_key': execution_draft.idempotency_key,
                'execution_idempotency_fingerprint': execution_draft.idempotency_fingerprint,
                'execution_correlation_id': execution_draft.correlation_id,
            }

        obj = Scan.objects.create(
            project=project, name=scan.name, scan_type=scan.scan_type, asset=asset,
            authorization_decision=authorization, engines=engines, depth=scan.depth,
            config=scan.config, initiated_by_id=user_id, status=Scan.Status.QUEUED,
            **execution_fields,
        )
        if execution_draft is not None or request_key:
            return obj, engines, True
        return obj, engines


@sync_to_async
def _create_scan(scan: ScanCreate, user_id: str, execution_draft: GovernedExecutionDraft | None = None):
    """Create a scan, retrying only SQLite's deferred-transaction lock race.

    PostgreSQL serializes contenders on the locked project row. SQLite ignores
    SELECT FOR UPDATE and can instead fail a read-to-write transaction upgrade
    with "database table is locked". The failed atomic block has rolled back;
    retrying re-reads the idempotency key after the winner commits. A SQLite
    uniqueness race follows the same re-read/fingerprint-check path. The unique
    database constraint remains the final arbiter, and persistent locks or
    unrelated integrity errors still raise instead of being hidden.
    """
    from django.db import IntegrityError, OperationalError, connection

    retry_deadline = time.monotonic() + 2.0
    attempt = 0
    while True:
        try:
            return _create_scan_once(scan, user_id, execution_draft)
        except (OperationalError, IntegrityError) as exc:
            error = str(exc).lower()
            sqlite_lock = isinstance(exc, OperationalError) and 'locked' in error
            sqlite_idempotency_conflict = (
                isinstance(exc, IntegrityError)
                and 'unique constraint failed' in error
                and 'scans_scan' in error
                and bool(scan.idempotency_key or (execution_draft and execution_draft.idempotency_key))
            )
            if connection.vendor != 'sqlite' or not (sqlite_lock or sqlite_idempotency_conflict):
                raise
            remaining = retry_deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(0.005 * (attempt + 1), 0.05, remaining))
            attempt += 1


@sync_to_async
def _attach_celery_task(scan_id: str, task_id: str):
    scan = Scan.objects.get(pk=scan_id)
    scan.celery_task_id = task_id
    scan.save(update_fields=['celery_task_id', 'updated_at'])
    return scan


@router.post('/', response_model=ScanResponse, status_code=201)
async def create_scan(scan: ScanCreate, user=Depends(get_current_user)):
    response = await _create_scan(scan, str(user.get('user_id')))
    created, engines = response[:2]
    created_new = response[2] if len(response) == 3 else True
    if created_new:
        result = _dispatch_primary_scan(str(created.id), engines[0])
        created = await _attach_celery_task(str(created.id), result.id)
    return await _serialize_scan(created)


@sync_to_async
def _get_scan(scan_id: str, user_id: str):
    return Scan.objects.select_related('project').filter(id=scan_id).filter(
        project_access_q(user_id, relation="project")
    ).first()


@router.get('/{scan_id}', response_model=ScanResponse)
async def get_scan(scan_id: str, user=Depends(require_scan_read)):
    scan = await _get_scan(scan_id, str(user.get('user_id')))
    if not scan:
        raise HTTPException(status_code=404, detail='Scan not found')
    return await _serialize_scan(scan)


@sync_to_async
def _delete_scan(scan_id: str, user_id: str):
    from django_project.users.models import User

    # Deletion must not be a side effect of project read access. Preserve
    # produced findings/evidence and never remove an active queued task.
    with transaction.atomic():
        scan = Scan.objects.select_for_update().filter(id=scan_id).filter(
            project_access_q(user_id, relation="project")
        ).first()
        if not scan:
            return False
        actor = User.objects.filter(pk=user_id, is_active=True).first()
        if not actor or not actor.has_permission('scan.cancel'):
            raise HTTPException(status_code=403, detail='Permission required: scan.cancel')
        if (scan.status in {Scan.Status.QUEUED, Scan.Status.RUNNING, Scan.Status.PAUSED}
                or scan.celery_task_id):
            raise HTTPException(status_code=409, detail='Active or dispatched scans cannot be deleted')
        if (scan.evidence.exists() or scan.vulnerabilities.exists()
                or scan.engine_executions.exists()):
            raise HTTPException(status_code=409, detail='Scans with findings, evidence, or execution history cannot be deleted')
        scan.delete()
        return True


@router.delete('/{scan_id}')
async def delete_scan(scan_id: str, user=Depends(get_current_user)):
    if not await _delete_scan(scan_id, str(user.get('user_id'))):
        raise HTTPException(status_code=404, detail='Scan not found')
    return {'message': 'Scan deleted'}


@sync_to_async
def _logs(scan_id: str, user_id: str, limit: int):
    scan = Scan.objects.filter(id=scan_id).filter(
        project_access_q(user_id, relation="project")
    ).first()
    if not scan:
        return None
    return [{'id': str(x.id), 'level': x.level, 'message': x.message, 'context': x.context, 'created_at': x.created_at.isoformat()} for x in scan.logs.all()[:limit]]


@router.get('/{scan_id}/logs')
async def get_scan_logs(scan_id: str, limit: int = 100, user=Depends(require_scan_read)):
    result = await _logs(scan_id, str(user.get('user_id')), min(limit, 500))
    if result is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    return result


@sync_to_async
def _executions(scan_id: str, user_id: str):
    scan = Scan.objects.filter(id=scan_id).filter(
        project_access_q(user_id, relation="project")
    ).first()
    if not scan:
        return None
    return [
        {'id': str(x.id), 'engine': x.engine.name, 'status': x.status, 'progress': x.progress,
         'findings_found': x.findings_found, 'evidences_collected': x.evidences_collected,
         'result_data': x.result_data, 'error_message': x.error_message}
        for x in scan.engine_executions.select_related('engine').all()
    ]


@router.get('/{scan_id}/engine-executions')
async def get_engine_executions(scan_id: str, user=Depends(require_scan_read)):
    result = await _executions(scan_id, str(user.get('user_id')))
    if result is None:
        raise HTTPException(status_code=404, detail='Scan not found')
    return result

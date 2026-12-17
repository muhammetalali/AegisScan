from __future__ import annotations

from typing import Any, Optional
from uuid import UUID

from asgiref.sync import sync_to_async
from django.db import transaction
from django.db.models import Q
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator

from ..core.dependencies import get_current_user, is_primary_company_owner, project_access_q
from django_project.projects.models import Project, ProjectMembership
from enterprise.integrations import _validate_integration_url, _validate_secret_reference
from enterprise.models import ExternalIntegration, IntegrationSyncRun, Notification, Organization, OrganizationMembership, SBOMArtifact
from enterprise.services import ensure_project_tenant
from enterprise.tasks import dispatch_integration, ingest_sbom_task, run_integration_acceptance_test, send_notification, sync_external_integration_task

router=APIRouter()

class NotificationCreate(BaseModel):
    project_id:UUID
    channel:str
    event_type:str=Field(min_length=1,max_length=100)
    payload:dict[str,Any]=Field(default_factory=dict)
    user_id:int|None=Field(default=None,ge=1)

class IntegrationCreate(BaseModel):
    project_id:UUID
    kind:str
    name:str
    base_url:str
    secret_ref:str=''
    config:dict[str,Any]=Field(default_factory=dict)

    @field_validator('base_url')
    @classmethod
    def check_base_url(cls, v: str) -> str:
        _validate_integration_url(v)
        return v

    @field_validator('secret_ref')
    @classmethod
    def check_secret_ref(cls, v: str) -> str:
        return _validate_secret_reference(v)

class IntegrationAcceptanceTestCreate(BaseModel):
    project_id:UUID
    event:dict[str,Any]=Field(default_factory=dict)

class SBOMCreate(BaseModel):
    project_id:UUID
    source:str
    source_ref:str
    document:dict[str,Any]

async def _project(project_id:UUID,user):
    project=await sync_to_async(lambda:Project.objects.filter(id=project_id).filter(project_access_q(str(user.get('user_id')))).first())()
    if not project: raise HTTPException(status_code=404,detail='Project not found or inaccessible')
    return project


@sync_to_async
def _require_project_admin(project_id: UUID, user_id: str) -> None:
    """Raise 403 unless the user is a project owner/admin or the primary company owner."""
    if is_primary_company_owner(user_id):
        return
    # Project owner (the foreign-key owner) is implicitly an admin even without
    # a membership row, consistent with project_access_q.
    is_owner_or_admin = ProjectMembership.objects.filter(
        project_id=project_id,
        user_id=user_id,
        role__in=[ProjectMembership.Role.OWNER, ProjectMembership.Role.ADMIN],
    ).exists() or Project.objects.filter(id=project_id, owner_id=user_id).exists()
    if not is_owner_or_admin:
        raise HTTPException(status_code=403, detail='Admin or owner role required for this operation')


@sync_to_async
def _require_org_admin(organization_id, user_id: str) -> None:
    """Raise 403 unless an active org is managed by its owner/admin."""
    if not Organization.objects.filter(id=organization_id, is_active=True).exists():
        raise HTTPException(status_code=403, detail='Active organization required for this operation')
    if is_primary_company_owner(user_id):
        return
    is_owner_or_admin = OrganizationMembership.objects.filter(
        organization_id=organization_id,
        user_id=user_id,
        role__in=[OrganizationMembership.Role.OWNER, OrganizationMembership.Role.ADMIN],
        is_active=True,
    ).exists() or Organization.objects.filter(
        id=organization_id, owner_id=user_id, is_active=True,
    ).exists()
    if not is_owner_or_admin:
        raise HTTPException(status_code=403, detail='Admin or owner role required for this operation')


@sync_to_async
def _notifications(user_id:str,project_id:Optional[str],status:Optional[str],limit:int,offset:int):
    access = Q(user_id=user_id) | Q(user__isnull=True, organization__memberships__user_id=user_id, organization__memberships__is_active=True)
    qs=Notification.objects.filter(access).distinct().order_by('-created_at')
    if status: qs=qs.filter(status=status)
    if project_id:
        qs=qs.filter(organization__project_links__project_id=project_id)
    return list(qs[offset:offset+limit])


def _notification_json(item:Notification):
    return {
        'id':str(item.id),
        'channel':item.channel,
        'event_type':item.event_type,
        'payload':item.payload or {},
        'status':item.status,
        'attempts':item.attempts,
        'last_error':item.last_error or None,
        'sent_at':item.sent_at.isoformat() if item.sent_at else None,
        'created_at':item.created_at.isoformat(),
    }


def _create_notification(org, body:NotificationCreate, requester_id:str) -> Notification:
    channel=str(body.channel).strip().lower()
    if channel not in set(Notification.Channel.values):
        raise HTTPException(status_code=422,detail='Unsupported notification channel')
    recipient_id=str(body.user_id) if body.user_id else requester_id
    recipient_exists=org.memberships.filter(user_id=recipient_id,is_active=True,user__is_active=True).exists()
    if not recipient_exists:
        raise HTTPException(status_code=404,detail='Notification recipient is not an active organization member')
    payload=dict(body.payload or {})
    if 'url' in payload:
        raise HTTPException(status_code=422,detail='Direct notification URLs are forbidden; use a tenant-owned integration_id')
    external_channels={Notification.Channel.WEBHOOK,Notification.Channel.SLACK,Notification.Channel.TEAMS,Notification.Channel.SIEM}
    if channel in external_channels:
        integration_id=str(payload.get('integration_id') or '').strip()
        integration=ExternalIntegration.objects.filter(id=integration_id,organization=org,enabled=True).first()
        if integration is None:
            raise HTTPException(status_code=422,detail='External notification requires an active tenant-owned integration_id')
        allowed_kinds={
            Notification.Channel.WEBHOOK:{ExternalIntegration.Kind.GENERIC_WEBHOOK},
            Notification.Channel.SLACK:{ExternalIntegration.Kind.SLACK},
            Notification.Channel.TEAMS:{ExternalIntegration.Kind.TEAMS},
            Notification.Channel.SIEM:{ExternalIntegration.Kind.SPLUNK,ExternalIntegration.Kind.ELASTIC,ExternalIntegration.Kind.SENTINEL,ExternalIntegration.Kind.QRADAR},
        }
        if integration.kind not in allowed_kinds[channel]:
            raise HTTPException(status_code=422,detail='Integration kind does not match the notification channel')
    with transaction.atomic():
        item=Notification.objects.create(
            organization=org,user_id=recipient_id,channel=channel,
            event_type=body.event_type.strip(),payload=payload,
        )
        transaction.on_commit(lambda:send_notification.delay(str(item.id)),robust=True)
    return item

@router.get('/notifications')
async def list_notifications(project_id:Optional[str]=None,status:Optional[str]=None,limit:int=Query(50,ge=1,le=200),offset:int=Query(0,ge=0),user=Depends(get_current_user)):
    return [_notification_json(item) for item in await _notifications(str(user.get('user_id')),project_id,status,limit,offset)]

@router.get('/notifications/{notification_id}')
async def get_notification(notification_id:UUID,user=Depends(get_current_user)):
    rows=await _notifications(str(user.get('user_id')),None,None,200,0)
    for item in rows:
        if item.id == notification_id:
            return _notification_json(item)
    raise HTTPException(status_code=404,detail='Notification not found')

@router.post('/notifications',status_code=202)
async def create_notification(body:NotificationCreate,user=Depends(get_current_user)):
    project=await _project(body.project_id,user); org=await sync_to_async(ensure_project_tenant)(project,str(user.get('user_id')))
    item=await sync_to_async(_create_notification)(org,body,str(user.get('user_id')))
    return {'id':str(item.id),'status':item.status}

@router.post('/integrations',status_code=201)
async def create_integration(body:IntegrationCreate,user=Depends(get_current_user)):
    project=await _project(body.project_id,user)
    await _require_project_admin(body.project_id, str(user.get('user_id')))
    org=await sync_to_async(ensure_project_tenant)(project,str(user.get('user_id')))
    kind=body.kind
    if kind not in set(ExternalIntegration.Kind.values): raise HTTPException(status_code=400,detail='Unsupported integration kind')
    item=await sync_to_async(ExternalIntegration.objects.create)(organization=org,kind=kind,name=body.name,base_url=body.base_url,secret_ref=body.secret_ref,config=body.config,created_by_id=str(user.get('user_id')))
    return {'id':str(item.id),'organization_id':str(org.id),'kind':item.kind,'enabled':item.enabled}

@router.post('/integrations/{integration_id}/test',status_code=202)
async def test_integration(integration_id:int,event:dict[str,Any],user=Depends(get_current_user)):
    item=await sync_to_async(lambda:ExternalIntegration.objects.filter(id=integration_id,organization__is_active=True,organization__memberships__user_id=str(user.get('user_id')),organization__memberships__is_active=True).select_related('organization').first())()
    if not item: raise HTTPException(status_code=404,detail='Integration not found')
    # Determine project through tenant link for permission check
    tenant_project=await sync_to_async(lambda:item.organization.project_links.first())()
    project_id=tenant_project.project_id if tenant_project else None
    if project_id:
        await _require_project_admin(project_id, str(user.get('user_id')))
    else:
        # Fail-closed: no project link — require org-level admin/owner
        await _require_org_admin(item.organization_id, str(user.get('user_id')))
    task=dispatch_integration.delay(str(item.id),event); return {'integration_id':str(item.id),'task_id':task.id}

@router.post('/integrations/{integration_id}/acceptance-test',status_code=202)
async def run_acceptance_test(integration_id:int,body:IntegrationAcceptanceTestCreate,user=Depends(get_current_user)):
    project=await _project(body.project_id,user)
    await _require_project_admin(body.project_id, str(user.get('user_id')))
    org=await sync_to_async(ensure_project_tenant)(project,str(user.get('user_id')))
    integration=await sync_to_async(lambda:ExternalIntegration.objects.filter(
        id=integration_id,organization=org,enabled=True,
    ).first())()
    if integration is None:
        raise HTTPException(status_code=404,detail='Enabled tenant-owned integration not found')
    task=run_integration_acceptance_test.delay(
        str(integration.id),str(project.id),str(user.get('user_id')),dict(body.event or {}),
    )
    return {
        'integration_id':str(integration.id),
        'project_id':str(project.id),
        'task_id':task.id,
        'status':'queued',
    }


@router.post('/sbom',status_code=202)
async def ingest_sbom(body:SBOMCreate,user=Depends(get_current_user)):
    project=await _project(body.project_id,user); org=await sync_to_async(ensure_project_tenant)(project,str(user.get('user_id')))
    task=ingest_sbom_task.delay(str(project.id),str(org.id),body.source,body.source_ref,body.document,str(user.get('user_id')))
    return {'project_id':str(project.id),'task_id':task.id,'status':'queued'}

@router.get('/projects/{project_id}/sbom')
async def list_sbom(project_id:UUID,user=Depends(get_current_user)):
    await _project(project_id,user)
    rows=await sync_to_async(lambda:list(SBOMArtifact.objects.filter(project_id=project_id).values('id','source','source_ref','format','sha256','component_count','created_at')))()
    return [{'id':str(x['id']),**{k:v for k,v in x.items() if k!='id'}} for x in rows]


@router.post('/integrations/{integration_id}/sync',status_code=202)
async def sync_integration(integration_id:int,project_id:UUID,user=Depends(get_current_user)):
    project=await _project(project_id,user)
    await _require_project_admin(project_id, str(user.get('user_id')))
    org=await sync_to_async(ensure_project_tenant)(project,str(user.get('user_id')))
    integration=await sync_to_async(lambda:ExternalIntegration.objects.filter(
        id=integration_id,organization=org,enabled=True,
        kind__in=[
            ExternalIntegration.Kind.GITHUB,ExternalIntegration.Kind.GITLAB,ExternalIntegration.Kind.BITBUCKET,
            ExternalIntegration.Kind.ECR,ExternalIntegration.Kind.GCR,ExternalIntegration.Kind.ACR,
            ExternalIntegration.Kind.HARBOR,ExternalIntegration.Kind.GHCR,
        ],
    ).first())()
    if integration is None:
        raise HTTPException(status_code=404,detail='Repository or registry integration not found')
    task=sync_external_integration_task.delay(str(integration.id),str(project.id),str(user.get('user_id')))
    return {'integration_id':str(integration.id),'project_id':str(project.id),'task_id':task.id,'status':'queued'}


@router.get('/integrations/{integration_id}/sync-runs')
async def integration_sync_runs(integration_id:int,project_id:UUID,limit:int=Query(50,ge=1,le=200),user=Depends(get_current_user)):
    project=await _project(project_id,user)
    rows=await sync_to_async(lambda:list(IntegrationSyncRun.objects.filter(
        integration_id=integration_id,project=project,
    ).order_by('-created_at').values(
        'id','sync_type','status','records_count','summary','error_message','started_at','completed_at','created_at'
    )[:limit]))()
    return [
        {
            **row,
            'id':str(row['id']),
            'started_at':row['started_at'].isoformat() if row['started_at'] else None,
            'completed_at':row['completed_at'].isoformat() if row['completed_at'] else None,
            'created_at':row['created_at'].isoformat(),
        }
        for row in rows
    ]

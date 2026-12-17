import os
os.environ.setdefault('DJANGO_SETTINGS_MODULE','django_project.settings')
import django
django.setup()
from .django_compat import install_django_import_aliases
install_django_import_aliases()
from fastapi import FastAPI,WebSocket,WebSocketDisconnect,Depends,HTTPException
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from asgiref.sync import sync_to_async
import asyncio,logging,time
from datetime import datetime,timezone
from .routers import scans,vulnerabilities,finding_dispositions,remediation,reports,assets,evidence,compliance,knowledge,digital_twin,posture,system,dashboard,validations,audit,assurance,assurance_graph,security_decision,decision_actions,governance,policy,enterprise,enterprise_extra,enterprise_gap,plugin_registry,attack_path,compliance_validation,intelligence,validation_contract,investigation,asset_authorization,capabilities,risk_correlation,web_security,wstg,oast,scheduled_scans,work_queue,threat_modeling,validated_attack_chain,business_logic_security,iast,burp_mcp,provider_approval,crypto_assets,crypto_lifecycle,fair_risk,agentic_security,attack_replay,assessment_launcher,web_labs
from .services.scan_orchestrator import ScanOrchestrator
from .services.websocket_manager import WebSocketManager
from .services.decision_action_orchestration import initialize_action_store
from .services.workflow_live_bridge import WorkflowLiveBridge
from .services.policy_engine import initialize_policy_store
from .core.config import settings
from .core.dependencies import get_current_user, require_permission, _is_active_user
from .core.csrf import CookieCSRFMiddleware
from .core.security import verify_token
from django_project.users.models import Permission, User
logging.basicConfig(level=logging.INFO); logger=logging.getLogger(__name__)
websocket_manager=WebSocketManager(); scan_orchestrator=ScanOrchestrator(websocket_manager); workflow_bridge=WorkflowLiveBridge(lambda event:websocket_manager.broadcast('workflow',event))
@asynccontextmanager
async def lifespan(app:FastAPI):
    initialize_action_store()
    initialize_policy_store()
    await workflow_bridge.start()
    await scan_orchestrator.start()
    readiness_task=asyncio.create_task(_readiness_monitor_loop(),name='dependency-readiness-monitor')
    try:
        yield
    finally:
        readiness_task.cancel()
        await asyncio.gather(readiness_task,return_exceptions=True)
        await workflow_bridge.stop()
        await scan_orchestrator.stop()
app=FastAPI(title='AegisScan Platform API',description='Security Validation Platform - High Performance API Layer',version='1.0.0',lifespan=lifespan,docs_url='/docs',redoc_url='/redoc')
app.add_middleware(CookieCSRFMiddleware,allowed_origins=settings.CORS_ORIGINS,auth_cookie_name=settings.AUTH_ACCESS_COOKIE)
app.add_middleware(CORSMiddleware,allow_origins=settings.CORS_ORIGINS,allow_credentials=True,allow_methods=['*'],allow_headers=['*'])
require_engine_admin=require_permission(Permission.SYSTEM_SETTINGS)
require_scan_create=require_permission(Permission.SCAN_CREATE)
require_scan_read=require_permission(Permission.SCAN_READ)
require_scan_cancel=require_permission(Permission.SCAN_CANCEL)
require_scan_restart=require_permission(Permission.SCAN_RESTART)
@sync_to_async
def _scan_access(scan_id:str,user_id:str)->bool:
    from django_project.scans.models import Scan
    scan=Scan.objects.select_related('project').filter(pk=scan_id).first(); return bool(scan and (str(scan.project.owner_id)==str(user_id) or scan.project.members.filter(pk=user_id).exists()))
@sync_to_async
def _validation_access(validation_id:str,user_id:str)->bool:
    from django_project.evidence.models import ValidationRun
    return ValidationRun.objects.filter(pk=validation_id,user_id=user_id).exists()
@sync_to_async
def _has_system_monitor_permission(user_id:str)->bool:
    user=User.objects.filter(pk=user_id,is_active=True).first()
    return bool(user and user.has_permission(Permission.SYSTEM_MONITOR))
async def _authenticate_socket(websocket: WebSocket):
    token = websocket.cookies.get(settings.AUTH_ACCESS_COOKIE)
    if not token:
        await websocket.close(code=4001)
        return None
    user = await verify_token(token)
    if (not user or type(user.get('auth_version')) is not int
            or not await _is_active_user(
                str(user.get('user_id') or ''), user['auth_version'])):
        await websocket.close(code=4001)
        return None
    return user


async def _receive_authorized_socket(websocket: WebSocket, identity: dict) -> None:
    """Check live revocation even on idle, already-admitted WebSocket sessions.

    Keep one pending ASGI receive task rather than cancelling receive_text on
    each polling cycle, because some ASGI servers cannot safely cancel it.
    Broadcast independently validates generation BEFORE each sensitive send.
    """
    receive_task = asyncio.create_task(websocket.receive_text())
    try:
        while True:
            if not await _is_active_user(
                str(identity.get('user_id') or ''), identity.get('auth_version')):
                await websocket.close(code=4001)
                return
            done, _ = await asyncio.wait({receive_task}, timeout=2.0)
            if receive_task in done:
                try:
                    receive_task.result()
                except WebSocketDisconnect:
                    return
                receive_task = asyncio.create_task(websocket.receive_text())
    finally:
        if not receive_task.done():
            receive_task.cancel()
            await asyncio.gather(receive_task, return_exceptions=True)

@app.websocket('/ws/workflow')
async def websocket_workflow(websocket:WebSocket):
    user=await _authenticate_socket(websocket)
    if not user:return
    await websocket_manager.connect('workflow',websocket, user)
    try:
        await websocket.send_json({'type':'workflow.connected','user_id':user.get('user_id')})
        await _receive_authorized_socket(websocket,user)
    finally: websocket_manager.disconnect('workflow',websocket)
@app.websocket('/ws/scan/{scan_id}')
async def websocket_scan_progress(websocket:WebSocket,scan_id:str):
    user=await _authenticate_socket(websocket)
    if not user or not await _scan_access(scan_id,str(user.get('user_id'))):
        if user: await websocket.close(code=4003)
        return
    await websocket_manager.connect(scan_id,websocket, user); await websocket_manager.connect(f'scan_{scan_id}',websocket, user)
    try:
        await _receive_authorized_socket(websocket,user)
    finally: websocket_manager.disconnect(scan_id,websocket); websocket_manager.disconnect(f'scan_{scan_id}',websocket)
@app.websocket('/ws/validations/{validation_id}')
async def websocket_validation_progress(websocket:WebSocket,validation_id:str):
    user=await _authenticate_socket(websocket)
    if not user or not await _validation_access(validation_id,str(user.get('user_id'))):
        if user: await websocket.close(code=4003)
        return
    await websocket_manager.connect(validation_id,websocket, user); await websocket_manager.connect(f'validation_{validation_id}',websocket, user)
    try:
        await _receive_authorized_socket(websocket,user)
    finally: websocket_manager.disconnect(validation_id,websocket); websocket_manager.disconnect(f'validation_{validation_id}',websocket)
@app.websocket('/ws/notifications')
async def websocket_notifications(websocket:WebSocket):
    user=await _authenticate_socket(websocket)
    if not user:return
    key=f'user_{user.get("user_id")}'; await websocket_manager.connect(key,websocket, user)
    try:
        await _receive_authorized_socket(websocket,user)
    finally: websocket_manager.disconnect(key,websocket)
@app.websocket('/ws/system/monitor')
async def websocket_system_monitor(websocket:WebSocket):
    user=await _authenticate_socket(websocket)
    if not user or not await _has_system_monitor_permission(str(user.get('user_id') or '')):
        if user: await websocket.close(code=4003)
        return
    await websocket_manager.connect('system_monitor',websocket, user)
    try:
        await _receive_authorized_socket(websocket,user)
    finally: websocket_manager.disconnect('system_monitor',websocket)
@app.get('/health')
async def health_check(): return {'status':'healthy','timestamp':datetime.now(timezone.utc).isoformat()}
_READINESS_PROBE_INTERVAL_SECONDS=2.0
_READINESS_STALE_AFTER_SECONDS=6.0
_readiness_state={
    'ready':False,
    'dependencies':None,
    'checked_at':0.0,
}

def _check_dependencies_sync()->dict:
    from urllib.parse import urlparse
    import redis,psycopg2
    database=urlparse(settings.DATABASE_URL)
    if database.scheme not in {'postgresql','postgres'}:
        raise RuntimeError(f'Unsupported DATABASE_URL scheme: {database.scheme}')
    conn=psycopg2.connect(settings.DATABASE_URL,connect_timeout=3)
    try:
        with conn.cursor() as cursor:
            cursor.execute('SELECT 1')
            cursor.fetchone()
    finally:
        conn.close()
    client=redis.from_url(
        settings.REDIS_URL,
        socket_connect_timeout=3,
        socket_timeout=3,
    )
    try:
        if client.ping() is not True:
            raise RuntimeError('Redis ping returned false')
    finally:
        client.close()
    return {'database':'ok','redis':'ok'}

async def _refresh_dependency_readiness()->None:
    try:
        dependencies=await asyncio.to_thread(_check_dependencies_sync)
    except Exception:
        _readiness_state['ready']=False
        _readiness_state['dependencies']=None
        _readiness_state['checked_at']=time.monotonic()
        logger.exception('Dependency readiness probe failed')
        return
    _readiness_state['ready']=True
    _readiness_state['dependencies']=dict(dependencies)
    _readiness_state['checked_at']=time.monotonic()

async def _readiness_monitor_loop()->None:
    while True:
        await _refresh_dependency_readiness()
        await asyncio.sleep(_READINESS_PROBE_INTERVAL_SECONDS)

def _readiness_snapshot()->dict:
    checked_at=float(_readiness_state.get('checked_at') or 0.0)
    age=max(0.0,time.monotonic()-checked_at) if checked_at else float('inf')
    ready=bool(_readiness_state.get('ready')) and age<=_READINESS_STALE_AFTER_SECONDS
    dependencies=_readiness_state.get('dependencies') if ready else None
    return {
        'ready':ready,
        'dependencies':dict(dependencies) if isinstance(dependencies,dict) else None,
        'age_seconds':age,
    }

@app.get('/ready')
async def readiness_check():
    snapshot=_readiness_snapshot()
    if not snapshot['ready']:
        raise HTTPException(status_code=503,detail={'ready':False,'reason':'dependency_unavailable'})
    return {
        'ready':True,
        'dependencies':snapshot['dependencies'],
        'timestamp':datetime.now(timezone.utc).isoformat(),
    }
app.include_router(scans.router,prefix='/scans',tags=['Scans']); app.include_router(scans.router,prefix='/api/v1/scans',tags=['Scans'])
app.include_router(capabilities.router,prefix='/api/v1/capabilities',tags=['Security Capabilities'])
app.include_router(assessment_launcher.router,prefix='/api/v1/assessment-launcher',tags=['Assessment Launcher'])
app.include_router(web_labs.router,prefix='/api/v1/web-labs',tags=['Web Labs Readiness'])
app.include_router(vulnerabilities.router,prefix='/vulnerabilities',tags=['Vulnerabilities']); app.include_router(vulnerabilities.router,prefix='/api/v1/vulnerabilities',tags=['Vulnerabilities'])
app.include_router(finding_dispositions.router,prefix='/vulnerabilities',tags=['Finding Dispositions']); app.include_router(finding_dispositions.router,prefix='/api/v1/vulnerabilities',tags=['Finding Dispositions'])
app.include_router(remediation.router,tags=['Remediation Workflow']); app.include_router(remediation.router,prefix='/api/v1',tags=['Remediation Workflow'])
app.include_router(reports.router,prefix='/reports',tags=['Reports']); app.include_router(reports.router,prefix='/api/v1/reports',tags=['Reports'])
app.include_router(assets.router,prefix='/assets',tags=['Assets']); app.include_router(assets.router,prefix='/api/v1/assets',tags=['Assets'])
app.include_router(asset_authorization.router,tags=['Asset Authorization'])
app.include_router(evidence.router,prefix='/api/v1/evidence',tags=['Evidence'])
app.include_router(iast.router,prefix='/api/v1/iast',tags=['IAST Enterprise Security'])
app.include_router(burp_mcp.router,prefix='/api/v1/burp-mcp',tags=['Burp MCP Gateway'])
app.include_router(provider_approval.router,prefix='/api/v1/provider-approvals',tags=['Provider Approval'])
app.include_router(crypto_assets.router,prefix='/api/v1/crypto-assets',tags=['Cryptographic Assets / CBOM'])
app.include_router(crypto_lifecycle.router,prefix='/api/v1/crypto-lifecycle',tags=['Crypto Lifecycle / PQC'])
app.include_router(fair_risk.router,prefix='/api/v1/fair-risk',tags=['FAIR Quantitative Risk'])
app.include_router(agentic_security.router,prefix='/api/v1/agentic-security',tags=['AI / Agentic Security'])
app.include_router(attack_replay.router,prefix='/api/v1/attack-replay',tags=['Attack Replay Sandbox'])
app.include_router(compliance.router,prefix='/compliance',tags=['Compliance']); app.include_router(compliance.router,prefix='/api/v1/compliance',tags=['Compliance'])
app.include_router(compliance_validation.router,prefix='/api/v1',tags=['Compliance Validation'])
app.include_router(knowledge.router,prefix='/knowledge',tags=['Knowledge']); app.include_router(knowledge.router,prefix='/api/v1/knowledge',tags=['Knowledge'])
app.include_router(digital_twin.router,prefix='/digital-twin',tags=['Digital Twin']); app.include_router(digital_twin.router,prefix='/api/v1/digital-twin',tags=['Digital Twin'])
app.include_router(attack_path.router,prefix='/api/v1/attack-path',tags=['Attack Path'])
app.include_router(validated_attack_chain.router,prefix='/api/v1/attack-path',tags=['Validated Attack Chain'])
app.include_router(threat_modeling.router,prefix='/api/v1/threat-modeling',tags=['Threat Modeling'])
app.include_router(intelligence.router,prefix='/api/v1/intelligence',tags=['Threat Intelligence'])
app.include_router(risk_correlation.router,prefix='/api/v1/risk-correlation',tags=['Risk Correlation'])
app.include_router(web_security.router,prefix='/api/v1/web-security',tags=['Web Security'])
app.include_router(wstg.router,prefix='/api/v1/wstg',tags=['WSTG Coverage'])
app.include_router(oast.router,prefix='/api/v1/oast',tags=['Governed OAST'])
app.include_router(scheduled_scans.router,prefix='/api/v1/scheduled-scans',tags=['Scheduled Scans'])
app.include_router(work_queue.router,prefix='/api/v1/work-queue',tags=['Governed Work Queue'])
app.include_router(business_logic_security.router,prefix='/api/v1/assurance/governance/business-logic',tags=['Business Logic Security'])
app.include_router(posture.router,prefix='/posture',tags=['Security Posture']); app.include_router(posture.router,prefix='/api/v1/posture',tags=['Security Posture'])
app.include_router(system.router,prefix='/system',tags=['System']); app.include_router(system.router,prefix='/api/v1/system',tags=['System'])
app.include_router(assurance.router,prefix='/api/v1/assurance',tags=['Assurance Correlation']); app.include_router(assurance_graph.router,prefix='/api/v1/assurance',tags=['Assurance Graph']); app.include_router(security_decision.router,prefix='/api/v1/assurance',tags=['Security Decision']); app.include_router(decision_actions.router,prefix='/api/v1/assurance',tags=['Decision Actions']); app.include_router(governance.router,prefix='/api/v1/assurance',tags=['Governance']); app.include_router(policy.router,prefix='/api/v1/assurance',tags=['Policy-as-Code'])
app.include_router(validation_contract.router,prefix='/api/v1',tags=['Validation Contract']); app.include_router(investigation.router,prefix='/api/v1/investigation',tags=['Investigation'])
app.include_router(dashboard.router,prefix='/api',tags=['Dashboard']); app.include_router(dashboard.router,prefix='/api/v1',tags=['Dashboard'])
app.include_router(validations.router,prefix='/api',tags=['Validations']); app.include_router(validations.router,prefix='/api/v1',tags=['Validations'])
app.include_router(audit.router,prefix='/api',tags=['Audit']); app.include_router(audit.router,prefix='/api/v1',tags=['Audit'])
app.include_router(enterprise.router,prefix='/api/v1/enterprise',tags=['Enterprise']); app.include_router(enterprise_extra.router,prefix='/api/v1/enterprise',tags=['Enterprise Integrations']); app.include_router(enterprise_gap.router,prefix='/api/v1/enterprise-gap',tags=['Enterprise Gap Closure']); app.include_router(plugin_registry.router,prefix='/api/v1/plugins',tags=['Plugin Registry'])
@app.post('/scans/{scan_id}/start')
@app.post('/api/v1/scans/{scan_id}/start')
async def start_scan(scan_id:str,user=Depends(require_scan_create)): return await scan_orchestrator.start_scan(scan_id,user)
@app.post('/scans/{scan_id}/pause')
@app.post('/api/v1/scans/{scan_id}/pause')
async def pause_scan(scan_id:str,user=Depends(require_scan_restart)): return await scan_orchestrator.pause_scan(scan_id,user)
@app.post('/scans/{scan_id}/resume')
@app.post('/api/v1/scans/{scan_id}/resume')
async def resume_scan(scan_id:str,user=Depends(require_scan_restart)): return await scan_orchestrator.resume_scan(scan_id,user)
@app.post('/scans/{scan_id}/cancel')
@app.post('/api/v1/scans/{scan_id}/cancel')
async def cancel_scan(scan_id:str,user=Depends(require_scan_cancel)): return await scan_orchestrator.cancel_scan(scan_id,user)
@app.post('/scans/{scan_id}/restart')
@app.post('/api/v1/scans/{scan_id}/restart')
async def restart_scan(scan_id:str,user=Depends(require_scan_restart)): return await scan_orchestrator.restart_scan(scan_id,user)
@app.get('/scans/{scan_id}/progress')
@app.get('/api/v1/scans/{scan_id}/progress')
async def get_scan_progress(scan_id:str,user=Depends(require_scan_read)): return await scan_orchestrator.get_progress(scan_id,user)
async def _list_engines(user=Depends(get_current_user)): return await scan_orchestrator.list_engines()
async def _enable_engine(engine_name:str,user=Depends(require_engine_admin)): return await scan_orchestrator.enable_engine(engine_name)
async def _disable_engine(engine_name:str,user=Depends(require_engine_admin)): return await scan_orchestrator.disable_engine(engine_name)
@app.get('/engines')
async def list_engines_legacy(user=Depends(get_current_user)): return await _list_engines(user)
@app.get('/api/v1/engines')
async def list_engines_api(user=Depends(get_current_user)): return await _list_engines(user)
@app.post('/engines/{engine_name}/enable')
async def enable_engine_legacy(engine_name:str,user=Depends(require_engine_admin)): return await _enable_engine(engine_name,user)
@app.post('/api/v1/engines/{engine_name}/enable')
async def enable_engine_api(engine_name:str,user=Depends(require_engine_admin)): return await _enable_engine(engine_name,user)
@app.post('/engines/{engine_name}/disable')
async def disable_engine_legacy(engine_name:str,user=Depends(require_engine_admin)): return await _disable_engine(engine_name,user)
@app.post('/api/v1/engines/{engine_name}/disable')
async def disable_engine_api(engine_name:str,user=Depends(require_engine_admin)): return await _disable_engine(engine_name,user)
if __name__=='__main__':
    import uvicorn; uvicorn.run(app,host='0.0.0.0',port=8001)

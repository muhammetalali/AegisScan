from __future__ import annotations

import pytest

from django_project.assets.models import Asset, AssetAuthorization, TechnologyFingerprint
from django_project.evidence.models import Evidence
from django_project.projects.models import Project
from django_project.scans.models import Scan, ScanEngine, ScanEngineExecution, ScanLog
from django_project.users.models import User
from django_project.vulnerabilities.models import Vulnerability
from fastapi_app.services import authorization_guard, nmap_execution_provider
from fastapi_app.services.scanner_adapters import ScanResult
from fastapi_app.tasks import advanced_scans, security_scan


NMAP_XML = '''<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" version="7.95">
  <host>
    <status state="up" />
    <address addr="172.18.0.4" addrtype="ipv4" />
    <ports>
      <port protocol="tcp" portid="80"><state state="open" /><service name="http" product="nginx" version="1.27" /></port>
    </ports>
  </host>
  <runstats><hosts up="1" down="0" total="1" /></runstats>
</nmaprun>'''


@pytest.mark.django_db
def test_nmap_redelivery_does_not_rerun_or_duplicate_durable_state(monkeypatch):
    user = User.objects.create_user(email='redelivery@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name='Redelivery', slug='redelivery', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name='Authorized target', slug='authorized-target', type=Asset.Type.IP_ADDRESS, configuration={'host': 'aegis-scan-target'})
    decision = AssetAuthorization.objects.create(asset=asset, actor=user, authorized=True, target_snapshot='aegis-scan-target', reason='test authorization')
    scan = Scan.objects.create(project=project, name='Idempotent Nmap', scan_type=Scan.Type.IP, depth=Scan.Depth.QUICK, asset=asset, authorization_decision=decision, engines=['nmap'], config={'target': 'aegis-scan-target'}, initiated_by=user, status=Scan.Status.QUEUED)

    class StubNmap:
        calls = 0
        def run(self, request, timeout, state_getter=None):
            assert callable(state_getter)
            assert state_getter() == Scan.Status.RUNNING
            self.calls += 1
            return ScanResult('nmap', request.target, 0, NMAP_XML, '')

    stub = StubNmap()
    monkeypatch.setenv('AUTHORIZED_SCAN_TARGETS', 'aegis-scan-target')
    # This test runs without a network resolver; dedicated scope/egress tests
    # validate the real boundary. Admit only this already-authorized fixture.
    monkeypatch.setattr(authorization_guard, '_require_worker_egress',
                        lambda target, **_kwargs: (True, '') if target == 'aegis-scan-target'
                        else (False, 'Execution blocked: fixture target out of scope'))
    # Redelivery must traverse the authoritative provider-routing layer while
    # replacing only its legacy tool adapter for deterministic test execution.
    monkeypatch.setattr(nmap_execution_provider, 'get_tool', lambda name: stub)
    first = security_scan.run_nmap_scan.run(str(scan.id)); second = security_scan.run_nmap_scan.run(str(scan.id))
    scan.refresh_from_db()
    assert first['status'] == Scan.Status.COMPLETED; assert second['status'] == Scan.Status.COMPLETED; assert second['redelivered'] is True; assert stub.calls == 1
    assert ScanEngineExecution.objects.filter(scan=scan).count() == 1; assert ScanLog.objects.filter(scan=scan, message='nmap execution started').count() == 1
    assert Vulnerability.objects.filter(scan=scan, source_engine='nmap').count() == 1; assert Evidence.objects.filter(scan=scan, source='nmap', evidence_type='scanner_output').count() == 1
    fingerprints = TechnologyFingerprint.objects.filter(asset=asset, source='nmap', category='network_service')
    assert fingerprints.count() == 1
    assert fingerprints.get().name == '172.18.0.4 nginx tcp/80'
    assert fingerprints.get().version == '1.27'
    assert str(scan.id) in fingerprints.get().evidence

    # A later authorized scan updates the same inventory observation instead
    # of inventing a second asset or accumulating duplicate service records.
    next_scan = Scan.objects.create(
        project=project, name='Subsequent Nmap', scan_type=Scan.Type.IP,
        depth=Scan.Depth.QUICK, asset=asset, authorization_decision=decision,
        engines=['nmap'], config={'target': 'aegis-scan-target'},
        initiated_by=user, status=Scan.Status.QUEUED,
    )
    followup = security_scan.run_nmap_scan.run(str(next_scan.id))
    assert followup['status'] == Scan.Status.COMPLETED
    assert stub.calls == 2
    assert fingerprints.count() == 1
    assert str(next_scan.id) in fingerprints.get().evidence


@pytest.mark.django_db
@pytest.mark.parametrize(
    ('engine_name', 'scan_type', 'asset_type', 'configuration', 'terminal_status', 'execution_status'),
    [
        ('nmap', Scan.Type.IP, Asset.Type.IP_ADDRESS, {'host': 'terminal-nmap'}, Scan.Status.COMPLETED, ScanEngineExecution.ExecutionStatus.COMPLETED),
        ('nuclei', Scan.Type.URL, Asset.Type.WEBSITE, {'url': 'http://terminal-nuclei.invalid'}, Scan.Status.FAILED, ScanEngineExecution.ExecutionStatus.FAILED),
        ('masscan', Scan.Type.NETWORK, Asset.Type.NETWORK_RANGE, {'cidr': '10.77.0.0/24'}, Scan.Status.PARTIAL, ScanEngineExecution.ExecutionStatus.FAILED),
        ('semgrep', Scan.Type.CODE, Asset.Type.SOURCE_CODE, {'path': '/tmp/terminal-semgrep'}, Scan.Status.CANCELLED, ScanEngineExecution.ExecutionStatus.SKIPPED),
    ],
)
def test_terminal_redelivery_is_read_only_before_authorization_or_engine_execution(
    monkeypatch,
    engine_name,
    scan_type,
    asset_type,
    configuration,
    terminal_status,
    execution_status,
):
    user = User.objects.create_user(email=f'terminal-{engine_name}@example.invalid', password='Strong-Test-Password-123!')
    project = Project.objects.create(name=f'Terminal {engine_name}', slug=f'terminal-{engine_name}', owner=user)
    asset = Asset.objects.create(project=project, owner=user, name=f'{engine_name} target', slug=f'{engine_name}-target', type=asset_type, configuration=configuration)
    scan = Scan.objects.create(
        project=project,
        name=f'Terminal {engine_name}',
        scan_type=scan_type,
        depth=Scan.Depth.QUICK,
        asset=asset,
        authorization_decision=None,
        engines=[engine_name],
        config={},
        initiated_by=user,
        status=terminal_status,
        progress=100,
        error_message='durable terminal outcome' if terminal_status != Scan.Status.COMPLETED else '',
    )
    engine = ScanEngine.objects.create(
        name=engine_name,
        display_name=engine_name.title(),
        category=ScanEngine.EngineCategory.RECON if engine_name in {'nmap', 'masscan'} else ScanEngine.EngineCategory.ANALYSIS,
        status=ScanEngine.EngineStatus.ACTIVE,
    )
    execution = ScanEngineExecution.objects.create(
        scan=scan,
        engine=engine,
        status=execution_status,
        progress=100,
        result_data={'target': configuration.get('host') or configuration.get('url') or configuration.get('cidr'), 'source': configuration.get('path'), 'finding_ids': ['durable-finding']},
    )

    def must_not_run(*_args, **_kwargs):
        raise AssertionError('terminal redelivery invoked a scanner binary')

    if engine_name == 'nmap':
        monkeypatch.setattr(security_scan, 'get_tool', must_not_run)
        monkeypatch.setattr(nmap_execution_provider, 'get_tool', must_not_run)
        task = security_scan.run_nmap_scan
    elif engine_name == 'nuclei':
        monkeypatch.setattr(security_scan, 'run_nuclei_with_provider', must_not_run)
        task = security_scan.run_nuclei_scan
    elif engine_name == 'masscan':
        monkeypatch.setattr(advanced_scans, 'run_masscan_with_provider', must_not_run)
        task = advanced_scans.run_masscan_scan
    else:
        monkeypatch.setattr(advanced_scans, 'run_semgrep_with_provider', must_not_run)
        task = advanced_scans.run_semgrep_scan

    before = {
        'executions': ScanEngineExecution.objects.filter(scan=scan).count(),
        'logs': ScanLog.objects.filter(scan=scan).count(),
        'evidence': Evidence.objects.filter(scan=scan).count(),
        'findings': Vulnerability.objects.filter(scan=scan).count(),
    }
    result = task.run(str(scan.id))
    scan.refresh_from_db(); execution.refresh_from_db()

    assert result['status'] == terminal_status
    assert result['redelivered'] is True
    assert result['terminal'] is True
    assert scan.status == terminal_status
    assert scan.progress == 100
    assert execution.status == execution_status
    assert ScanEngineExecution.objects.filter(scan=scan).count() == before['executions']
    assert ScanLog.objects.filter(scan=scan).count() == before['logs']
    assert Evidence.objects.filter(scan=scan).count() == before['evidence']
    assert Vulnerability.objects.filter(scan=scan).count() == before['findings']


@pytest.mark.django_db(transaction=True)
def test_concurrent_nmap_redelivery_has_one_atomic_execution_claim(monkeypatch):
    """A duplicate delivered while the provider is blocked must not run it again."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event

    from django.db import connections

    user = User.objects.create_user(
        email='concurrent-redelivery@example.invalid',
        password='Strong-Test-Password-123!',
    )
    project = Project.objects.create(
        name='Concurrent redelivery', slug='concurrent-redelivery', owner=user,
    )
    asset = Asset.objects.create(
        project=project, owner=user, name='Authorized target',
        slug='concurrent-authorized-target', type=Asset.Type.IP_ADDRESS,
        configuration={'host': 'aegis-scan-target'},
    )
    decision = AssetAuthorization.objects.create(
        asset=asset, actor=user, authorized=True,
        target_snapshot='aegis-scan-target', reason='concurrent claim test',
    )
    scan = Scan.objects.create(
        project=project, name='Concurrent Nmap', scan_type=Scan.Type.IP,
        depth=Scan.Depth.QUICK, asset=asset, authorization_decision=decision,
        engines=['nmap'], config={'target': 'aegis-scan-target'},
        initiated_by=user, status=Scan.Status.QUEUED,
    )

    provider_entered = Event()
    release_provider = Event()

    class BlockingNmap:
        calls = 0

        def run(self, request, timeout, state_getter=None):
            self.calls += 1
            provider_entered.set()
            assert release_provider.wait(timeout=20), 'test did not release provider'
            return ScanResult('nmap', request.target, 0, NMAP_XML, '')

    stub = BlockingNmap()
    monkeypatch.setenv('AUTHORIZED_SCAN_TARGETS', 'aegis-scan-target')
    monkeypatch.setattr(
        authorization_guard, '_require_worker_egress',
        lambda target, **_kwargs: (target == 'aegis-scan-target', ''),
    )
    monkeypatch.setattr(nmap_execution_provider, 'get_tool', lambda name: stub)

    def invoke():
        try:
            return security_scan.run_nmap_scan.run(str(scan.id))
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first_future = pool.submit(invoke)
        assert provider_entered.wait(timeout=10), 'first worker did not reach provider'
        duplicate_future = pool.submit(invoke)
        duplicate = duplicate_future.result(timeout=10)
        release_provider.set()
        first = first_future.result(timeout=20)

    assert first['status'] == Scan.Status.COMPLETED
    assert duplicate['status'] == Scan.Status.RUNNING
    assert duplicate['redelivered'] is True
    assert duplicate['already_running'] is True
    assert stub.calls == 1

    completed = security_scan.run_nmap_scan.run(str(scan.id))
    assert completed['status'] == Scan.Status.COMPLETED
    assert completed['redelivered'] is True
    assert stub.calls == 1
    assert ScanEngineExecution.objects.filter(scan=scan).count() == 1
    assert Evidence.objects.filter(scan=scan, source='nmap').count() == 1

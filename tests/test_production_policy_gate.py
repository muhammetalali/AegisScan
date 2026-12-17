from __future__ import annotations

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path


PATH = Path(__file__).parents[1] / 'aegis-platform/scripts/production_policy_gate.py'
SPEC = spec_from_file_location('production_policy_gate', PATH)
MODULE = module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(MODULE)

_IMAGE_DIGEST = 'sha256:' + ('a' * 64)
_OTHER_IMAGE_DIGEST = 'sha256:' + ('b' * 64)


def hardened_service(**extra):
    return {'read_only': True, 'security_opt': ['no-new-privileges:true'], 'cap_drop': ['ALL'], **extra}


def scanner_handoff_service(**extra):
    return {'read_only': True, 'cap_drop': ['ALL'], **extra}


def valid_model():
    return {
        'networks': {
            'backup_db': {'internal': True},
            'backup_egress': {'internal': False},
        },
        'services': {
        'nginx': {'ports': [{'published': '443', 'target': 443}]},
        'postgres': {'environment': {'POSTGRES_PASSWORD': 'non-default-secret'}, 'networks': {'default': {}, 'backup_db': {}}},
        'redis': {}, 'frontend': {},
        'django': hardened_service(volumes=[{'type':'volume','source':'media_data'}]),
        'fastapi': hardened_service(environment={
            'AEGIS_SCAN_SCOPE_MODE':'asset-authorization',
            'AEGIS_ASSESSMENT_LAUNCHER_MODE':'asset-authorization',
            'AUTHORIZED_SCAN_TARGETS':'security.example',
        }),
        'celery_worker': hardened_service(
            environment={'AEGIS_SCAN_SCOPE_MODE':'asset-authorization','AUTHORIZED_SCAN_TARGETS':'security.example'},
            command='celery -A fastapi_app.celery_app worker -Q default',
        ),
        'scanner_worker': scanner_handoff_service(
            environment={
                'AEGIS_SCAN_SCOPE_MODE':'asset-authorization',
                'AUTHORIZED_SCAN_TARGETS':'security.example',
                'AEGIS_RECON_PROVIDER':'default-kali',
                'AEGIS_RECON_LEGACY_DISABLED':'true',
                'AEGIS_KALI_RECON_CANARY_BPS':'0',
                'AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST':_IMAGE_DIGEST,
                'AEGIS_SEMGREP_WORKSPACE_ROOT':'/var/lib/aegis-semgrep',
            },
            command='sh /app/scanner-worker-entrypoint.sh',
            user='0:0',
            network_mode='service:scanner_egress',
            cap_add=['NET_RAW', 'SETUID', 'SETGID', 'SETPCAP', 'CHOWN'],
        ),
        'browser_worker': hardened_service(
            environment={
                'AEGIS_SCAN_SCOPE_MODE':'asset-authorization',
                'AUTHORIZED_SCAN_TARGETS':'security.example',
                'SECRET_KEY':'production-secret-key-value',
                'JWT_SECRET_KEY':'production-jwt-key-value',
                'DATABASE_URL':'postgresql://aegis:secret@postgres:5432/aegisdb',
                'REDIS_URL':'redis://redis:6379/0',
                'CELERY_BROKER_URL':'redis://redis:6379/0',
                'CELERY_RESULT_BACKEND':'redis://redis:6379/0',
                'CREDENTIAL_VAULT_KEYS':'valid-production-vault-key-placeholder',
                'CREDENTIAL_FINGERPRINT_KEY':'valid-production-fingerprint-key-value',
            },
            command='celery -A fastapi_app.celery_app worker -Q browser',
            user='10001:10001',
            network_mode='service:scanner_egress',
        ),
        'scanner_egress': hardened_service(
            cap_add=['NET_ADMIN'],
            environment={'SCANNER_EGRESS_PRIVATE_TARGETS':''},
        ),
        'kali_recon': {'image': f'ghcr.io/aegisscan/kali-recon@{_IMAGE_DIGEST}'},
        'celery_beat': hardened_service(environment={'AEGIS_SCAN_SCOPE_MODE':'asset-authorization','AUTHORIZED_SCAN_TARGETS':'security.example'}),
        'backup': hardened_service(
            user='10001:10001',
            networks={'backup_db': {}, 'backup_egress': {}},
            environment={
                'AEGIS_BACKUP_KEEP_LOCAL_PLAINTEXT':'false',
                'AEGIS_BACKUP_REQUIRE_VERSIONING':'true',
                'AEGIS_BACKUP_S3_ENDPOINT':'https://backups.example.com',
            },
            volumes=[
                {'type':'bind','source':'/run/aegis/s3.json','target':'/run/secrets/s3-credentials.json','read_only':True},
                {'type':'bind','source':'/run/aegis/backup.key','target':'/run/secrets/encryption.key','read_only':True},
            ],
        ),
    }}


def kali_model(*, image=f'ghcr.io/aegisscan/kali-recon@{_IMAGE_DIGEST}', expected=_IMAGE_DIGEST):
    model = valid_model()
    model['services']['scanner_worker']['environment'].update({
        'AEGIS_RECON_PROVIDER': 'default-kali',
        'AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST': expected,
    })
    model['services']['kali_recon'] = {'image': image}
    return model


def test_accepts_hardened_resolved_production_model():
    assert MODULE.validate(valid_model()) == []


def test_accepts_asset_authorization_scope_with_empty_static_projection():
    model = valid_model()
    for name in ('fastapi', 'celery_worker', 'scanner_worker', 'browser_worker', 'celery_beat'):
        model['services'][name]['environment']['AUTHORIZED_SCAN_TARGETS'] = ''
    assert MODULE.validate(model) == []


def test_rejects_missing_asset_authorization_scope_mode():
    model = valid_model()
    model['services']['scanner_worker']['environment']['AEGIS_SCAN_SCOPE_MODE'] = ''
    failures = MODULE.validate(model)
    assert any('current immutable AssetAuthorization decisions' in item for item in failures)


def test_rejects_missing_lab_or_arbitrary_assessment_launcher_modes():
    for mode in ('', 'single-operator-lab', 'anything-goes', 'existing-governed-decision'):
        model = valid_model()
        model['services']['fastapi']['environment']['AEGIS_ASSESSMENT_LAUNCHER_MODE'] = mode
        failures = MODULE.validate(model)
        assert any('governed/explicit asset authorization' in item for item in failures), (mode, failures)


def test_production_compose_pins_governed_launcher_and_disables_single_label_targets():
    compose = (
        Path(__file__).parents[1] / 'aegis-platform/docker-compose.prod.yml'
    ).read_text(encoding='utf-8')
    assert 'AEGIS_ASSESSMENT_LAUNCHER_MODE:-asset-authorization' in compose
    assert 'AEGIS_ASSESSMENT_LAUNCHER_MODE:-single-operator-lab' not in compose
    assert 'ALLOW_SINGLE_LABEL_SCAN_TARGETS: "0"' in compose


def test_accepts_kali_recon_digest_qualified_image_bound_to_expected_digest():
    assert MODULE.validate(kali_model()) == []
    assert MODULE.validate(kali_model(image=_IMAGE_DIGEST)) == []


def test_rejects_raw_kali_override_in_production_policy():
    model = kali_model()
    model['services']['scanner_worker']['environment']['AEGIS_RECON_PROVIDER'] = 'kali'
    failures = MODULE.validate(model)
    assert any('must be default-kali after M6 legacy Recon retirement' in item for item in failures)


def test_legacy_mode_is_rejected_after_retirement():
    model = valid_model()
    model['services']['scanner_worker']['environment']['AEGIS_RECON_PROVIDER'] = 'legacy'
    failures = MODULE.validate(model)
    assert any('must be default-kali after M6 legacy Recon retirement' in item for item in failures)


def test_missing_retirement_lock_is_rejected():
    model = kali_model()
    model['services']['scanner_worker']['environment']['AEGIS_RECON_LEGACY_DISABLED'] = 'false'
    failures = MODULE.validate(model)
    assert any('AEGIS_RECON_LEGACY_DISABLED must be explicitly true' in item for item in failures)


def test_rejects_kali_recon_mutable_or_missing_image_selection():
    for image in ('', 'aegis-kali:recon', 'ghcr.io/aegisscan/kali-recon:latest'):
        failures = MODULE.validate(kali_model(image=image))
        assert any('immutable' in item for item in failures), (image, failures)

    model = kali_model()
    del model['services']['kali_recon']
    failures = MODULE.validate(model)
    assert any('requires the kali_recon production service' in item for item in failures)


def test_rejects_kali_recon_missing_malformed_or_mismatched_expected_digest():
    for expected in ('', 'sha256:bad', _OTHER_IMAGE_DIGEST):
        failures = MODULE.validate(kali_model(expected=expected))
        if expected == _OTHER_IMAGE_DIGEST:
            assert any('does not match' in item for item in failures), failures
        else:
            assert any('requires a valid' in item for item in failures), failures


def test_rejects_internal_ports_bind_mounts_fixture_scope_and_ci_target():
    model = valid_model()
    model['services']['scan_target'] = {}
    model['services']['postgres']['ports'] = [{'published':'5432','target':5432}]
    model['services']['django']['volumes'] = [{'type':'bind','source':'./backend'}]
    model['services']['fastapi']['environment']['AUTHORIZED_SCAN_TARGETS'] = 'aegis-scan-target'
    failures = MODULE.validate(model)
    assert any('scan_target' in item for item in failures)
    assert any('postgres publishes' in item for item in failures)
    assert any('bind mount' in item for item in failures)
    assert any('CI fixture' in item for item in failures)

    model['services']['scan_target'] = {'profiles': ['ci-only']}
    assert not any('scan_target is active' in item for item in MODULE.validate(model))


def test_rejects_lab_scope_drift_between_runtime_layers():
    model = valid_model()
    for name in ('fastapi', 'celery_worker', 'scanner_worker', 'browser_worker', 'celery_beat'):
        model['services'][name]['environment']['AEGIS_LAB_NETWORK_CIDRS'] = '192.168.49.0/24'
    model['services']['scanner_egress']['environment']['AEGIS_LAB_NETWORK_CIDRS'] = '192.168.50.0/24'
    failures = MODULE.validate(model)
    assert any('scanner_egress does not use the canonical AEGIS_LAB_NETWORK_CIDRS boundary' in item for item in failures)


def test_semgrep_workspace_requires_bounded_chown_bootstrap_capability():
    model = valid_model()
    model['services']['scanner_worker']['cap_add'].remove('CHOWN')
    failures = MODULE.validate(model)
    assert any('configured workspace contract' in item for item in failures)


def test_rejects_chown_without_audited_semgrep_workspace_contract():
    model = valid_model()
    del model['services']['scanner_worker']['environment']['AEGIS_SEMGREP_WORKSPACE_ROOT']
    failures = MODULE.validate(model)
    assert any('configured workspace contract' in item for item in failures)


def test_rejects_unaudited_semgrep_workspace_root():
    model = valid_model()
    model['services']['scanner_worker']['environment']['AEGIS_SEMGREP_WORKSPACE_ROOT'] = '/tmp/semgrep'
    failures = MODULE.validate(model)
    assert any('unaudited Semgrep workspace root' in item for item in failures)


def test_rejects_scanner_privilege_or_namespace_regressions():
    model = valid_model()
    model['services']['celery_worker']['cap_add'] = ['NET_RAW']
    model['services']['scanner_worker']['cap_add'] = ['NET_RAW', 'NET_ADMIN', 'SETUID', 'SETGID', 'SETPCAP']
    model['services']['scanner_worker']['network_mode'] = 'default'
    model['services']['scanner_worker']['user'] = '10001:10001'
    model['services']['scanner_worker']['security_opt'] = ['no-new-privileges:true']
    model['services']['scanner_egress']['cap_add'] = ['NET_RAW']
    model['services']['scanner_egress']['environment']['SCANNER_EGRESS_PRIVATE_TARGETS'] = 'aegis-scan-target'
    failures = MODULE.validate(model)
    assert any('general celery_worker retains' in item for item in failures)
    assert any('bootstrap capabilities must be exactly' in item for item in failures)
    assert any('scanner_worker must not receive NET_ADMIN' in item for item in failures)
    assert any('cannot enforce no-new-privileges' in item for item in failures)
    assert any('bounded capability handoff as uid 0' in item for item in failures)
    assert any('does not share the scanner_egress' in item for item in failures)
    assert any('scanner_egress lacks NET_ADMIN' in item for item in failures)
    assert any('scanner_egress should not receive NET_RAW' in item for item in failures)
    assert any('CI scan target' in item for item in failures)


def test_rejects_browser_worker_privilege_queue_or_namespace_regressions():
    model = valid_model()
    browser = model['services']['browser_worker']
    browser['cap_add'] = ['NET_RAW']
    browser['user'] = '0:0'
    browser['network_mode'] = 'default'
    browser['command'] = 'celery -A fastapi_app.celery_app worker -Q scanners'
    browser['security_opt'] = []

    failures = MODULE.validate(model)
    assert any('browser_worker must not receive Linux capabilities' in item for item in failures)
    assert any('browser_worker must run as a non-root' in item for item in failures)
    assert any('browser_worker does not share the scanner_egress' in item for item in failures)
    assert any('browser_worker is not pinned to the browser queue' in item for item in failures)
    assert any('browser_worker does not enforce no-new-privileges' in item for item in failures)


def test_rejects_browser_worker_missing_runtime_or_vault_environment():
    model = valid_model()
    browser = model['services']['browser_worker']
    for key in (
        'SECRET_KEY', 'JWT_SECRET_KEY', 'DATABASE_URL', 'REDIS_URL',
        'CELERY_BROKER_URL', 'CELERY_RESULT_BACKEND', 'CREDENTIAL_VAULT_KEYS',
        'CREDENTIAL_FINGERPRINT_KEY',
    ):
        broken = valid_model()
        broken['services']['browser_worker']['environment'][key] = ''
        failures = MODULE.validate(broken)
        assert any(f'browser_worker is missing required production runtime variable {key}' in item for item in failures)


def test_rejects_queue_or_handoff_regression():
    model = valid_model()
    model['services']['celery_worker']['command'] = 'celery -A fastapi_app.celery_app worker'
    model['services']['scanner_worker']['command'] = 'celery -A fastapi_app.celery_app worker -Q scanners'
    failures = MODULE.validate(model)
    assert any('default queue' in item for item in failures)
    assert any('capability handoff launcher' in item for item in failures)


def test_backend_images_drop_root_before_default_runtime():
    root = Path(__file__).parents[1] / 'aegis-platform/backend'
    for name in ('Dockerfile.django', 'Dockerfile.fastapi'):
        dockerfile = (root / name).read_text(encoding='utf-8')
        assert 'USER 10001:10001' in dockerfile
        assert dockerfile.rfind('USER 10001:10001') < dockerfile.rfind('CMD ')


def test_scanner_binaries_do_not_depend_on_file_capability_escalation():
    dockerfile = (
        Path(__file__).parents[1] / 'aegis-platform/backend/Dockerfile.django'
    ).read_text(encoding='utf-8')
    assert 'cap_net_admin' not in dockerfile
    assert 'setcap cap_net_raw' not in dockerfile
    assert 'libpcap0.8' in dockerfile
    assert 'command -v capsh' in dockerfile
    assert 'test -z "$(getcap "$nmap_binary")"' in dockerfile
    assert 'test -z "$(getcap "$masscan_binary")"' in dockerfile


def test_scanner_handoff_ends_nonroot_with_only_net_raw_and_scanners_queue():
    entrypoint = (
        Path(__file__).parents[1] / 'aegis-platform/backend/scanner-worker-entrypoint.sh'
    ).read_text(encoding='utf-8')
    assert '--keep=1' in entrypoint
    assert '--caps=cap_setpcap,cap_setuid,cap_setgid,cap_net_raw+eip' in entrypoint
    assert '--inh=cap_net_raw' in entrypoint
    assert '--user=aegis' in entrypoint
    assert entrypoint.index('--addamb=cap_net_raw') < entrypoint.index('--drop=cap_chown,cap_setuid,cap_setgid,cap_setpcap')
    assert '--caps=cap_net_raw+eip' in entrypoint
    assert '-Q scanners' in entrypoint
    assert 'cap_net_admin' not in entrypoint


def test_external_black_box_proves_final_scanner_runtime_capabilities():
    workflow = (
        Path(__file__).parents[1] / '.github/workflows/external-black-box-e2e.yml'
    ).read_text(encoding='utf-8')
    assert 'scanner-runtime pid=' in workflow
    assert 'Uid' in workflow and 'Gid' in workflow
    assert 'CapEff' in workflow and 'CapAmb' in workflow
    assert 'CAP_NET_RAW' in workflow
    assert 'CAP_NET_ADMIN' in workflow
    assert 'CAP_SETUID' in workflow
    assert 'CAP_SETGID' in workflow
    assert 'CAP_SETPCAP' in workflow
    assert 'expected 10001' in workflow


def test_external_black_box_proves_authenticated_report_listing():
    script = (
        Path(__file__).parents[1] / 'aegis-platform/e2e/external_black_box_e2e.py'
    ).read_text(encoding='utf-8')
    assert "f'{API_V1}/reports/'" in script
    assert "'Authenticated report listing',{200}" in script
    assert "params={'project_id':project_id,'limit':100}" in script
    assert "collection(reports_data,'Authenticated report listing')" in script
    assert "REPORT_LISTING=PASS" in script
    assert script.index("'Project creation',{201}") < script.index("'Authenticated report listing',{200}")


def test_external_black_box_proves_shared_runtime_network_namespace():
    workflow = (
        Path(__file__).parents[1] / '.github/workflows/external-black-box-e2e.yml'
    ).read_text(encoding='utf-8')
    assert "docker inspect -f '{{.Id}}' aegis-scanner-egress" in workflow
    assert "docker inspect -f '{{.HostConfig.NetworkMode}}' aegis-scanner-worker" in workflow
    assert 'EXPECTED_NETWORK_MODE="container:$EGRESS_ID"' in workflow
    assert 'scanner_worker is not attached to the scanner_egress runtime namespace' in workflow


def test_scanner_egress_image_installs_kernel_policy_tooling():
    root = Path(__file__).parents[1] / 'aegis-platform/docker/scanner-egress'
    dockerfile = (root / 'Dockerfile').read_text(encoding='utf-8')
    entrypoint = (root / 'entrypoint.sh').read_text(encoding='utf-8')
    assert 'nftables' in dockerfile
    assert 'iproute2' in dockerfile
    assert 'table netdev' in entrypoint
    assert 'hook egress' in entrypoint
    assert '169.254.0.0/16' in entrypoint
    promisc = 'ip link set "$IFACE" promisc on'
    policy_install = 'nft delete table netdev "$TABLE"'
    assert promisc in entrypoint
    assert entrypoint.index(promisc) < entrypoint.index(policy_install)


def test_backup_service_allows_only_audited_readonly_secret_binds():
    model = valid_model()
    assert MODULE.validate(model) == []
    model['services']['backup']['volumes'].append(
        {'type':'bind','source':'/etc','target':'/host-etc','read_only':True}
    )
    failures = MODULE.validate(model)
    assert any('backup uses host bind mount' in item for item in failures)


def test_backup_service_rejects_root_plaintext_retention_or_missing_versioning():
    model = valid_model()
    backup = model['services']['backup']
    backup['user'] = '0:0'
    backup['environment']['AEGIS_BACKUP_KEEP_LOCAL_PLAINTEXT'] = 'true'
    backup['environment']['AEGIS_BACKUP_REQUIRE_VERSIONING'] = 'false'
    failures = MODULE.validate(model)
    assert any('non-root' in item for item in failures)
    assert any('delete local plaintext' in item for item in failures)
    assert any('require remote bucket versioning' in item for item in failures)


def test_backup_service_requires_exact_secret_mount_targets():
    model = valid_model()
    model['services']['backup']['volumes'][0]['target'] = '/tmp/s3.json'
    failures = MODULE.validate(model)
    assert any('exactly the two audited read-only secret files' in item for item in failures)


def test_backup_service_rejects_network_reachability_regressions():
    model = valid_model()
    model['services']['backup']['networks']['default'] = {}
    model['networks']['backup_db']['internal'] = False
    failures = MODULE.validate(model)
    assert any('attach only to backup_db and backup_egress' in item for item in failures)
    assert any('backup_db network must be internal' in item for item in failures)

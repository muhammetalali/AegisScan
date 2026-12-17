from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
FRONTEND = ROOT / "aegis-platform" / "frontend" / "src"


def read(relative: str) -> str:
    return (FRONTEND / relative).read_text(encoding="utf-8")


def test_general_assessment_entry_routes_to_existing_launcher_without_replacing_it():
    app = read("App.tsx")
    entry = read("pages/assessments/AssessmentEntry.tsx")
    launcher = read("pages/assessments/AssessmentLauncher.tsx")

    assert 'path="/assess"' in app
    assert 'path="/projects/:id/assess"' in app
    assert "<AssessmentLauncher projectOverride={project.id} preferredMode={preferredMode} />" in entry
    assert "id:'url' as Mode" in launcher
    assert "id:'file' as Mode" in launcher
    assert "'/assessment-launcher/file'" in launcher
    assert "'/assessment-launcher/prepare'" in launcher


def test_global_navigation_uses_assessment_entry_while_finding_validation_remains_specific():
    navigation = read("components/layout/navigation.ts")
    palette = read("components/layout/CommandPalette.tsx")
    dashboard = read("pages/Dashboard.tsx")
    projects = read("pages/projects/Projects.tsx")
    findings = read("pages/vulnerabilities/Vulnerabilities.tsx")
    assets = read("pages/assets/Assets.tsx")

    assert "name: 'New Assessment', href: '/assess'" in navigation
    assert "label:'New Assessment',href:'/assess'" in palette
    assert "t('New assessment'), '/assess'" in dashboard
    assert 'to="/assess"' in projects
    assert "/projects/${encodeURIComponent(selected.project_id)}/assess" in assets
    assert "/validations/new?finding_id=" in findings
    assert "/validations/new?asset_id=" not in assets


def test_reports_use_canonical_collection_path_without_insecure_redirect() -> None:
    reports = read("pages/reports/Reports.tsx")

    assert "apiHelpers.get<Report[]>('/reports/?limit=100')" in reports
    assert "apiHelpers.get<Report[]>('/reports?limit=100')" not in reports

def test_production_black_box_proves_governed_url_assessment_launcher() -> None:
    e2e = (ROOT / "aegis-platform" / "e2e" / "external_black_box_e2e.py").read_text(encoding="utf-8")

    assert "if not CAPACITY_MODE:" in e2e
    assert "'Assessment Launcher URL prepare',{201}" in e2e
    assert "'mode':'url'" in e2e
    assert "launcher_scope_mode=='single-operator-lab'" in e2e
    assert "CONTROLLED_LAUNCH_URL_AUTH=AUTOMATIC" in e2e
    assert "launcher_scope_mode=='asset-authorization'" in e2e
    assert "CONTROLLED_LAUNCH_URL_PREPARE=PASS" in e2e
    assert "'Execute governed Assessment Launcher URL authorization',{200}" in e2e
    assert "'Assessment Launcher URL authorized re-prepare',{201}" in e2e
    assert "'web.httpx' not in launcher_caps" in e2e
    assert "f'{API_V1}/capabilities/web.httpx/execute'" in e2e
    assert "'Assessment Launcher URL web.httpx execution',{202}" in e2e
    assert "CONTROLLED_LAUNCH_URL_EXECUTION=PASS" in e2e

def test_black_box_proves_governed_file_assessment_and_deactivation_guard() -> None:
    e2e = (ROOT / "aegis-platform" / "e2e" / "external_black_box_e2e.py").read_text(encoding="utf-8")

    assert "AEGIS_E2E_FILE_ACCEPTANCE" in e2e
    assert "AEGIS_E2E_FILE_REQUIRE_FINDING" in e2e
    assert "f'Assessment Launcher {filename} prepare',{201}" in e2e
    assert "'code.semgrep'" in e2e
    assert "marker='CONTROLLED_LAUNCH_ZIP' if archive else 'CONTROLLED_LAUNCH_FILE'" in e2e
    assert "f'{marker}_AUTH=AUTOMATIC'" in e2e
    assert "f'{marker}_AUTH=PENDING'" in e2e
    assert "f'{marker}_PREPARE=PASS'" in e2e
    assert "'Assessment Launcher file Semgrep execution',{202}" in e2e
    assert "f'{marker}_EXECUTION=PASS'" in e2e
    assert "f'{marker}_FINDING=PASS'" in e2e
    assert "'Deactivate file assessment asset',{200}" in e2e
    assert "'Reject inactive file assessment execution',{404}" in e2e
    assert "f'{marker}_DEACTIVATION_GUARD=PASS'" in e2e


def test_scanner_ci_semgrep_workspace_is_explicit_and_read_only() -> None:
    compose_path = ROOT / "aegis-platform" / "docker-compose.ci.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    worker = compose["services"]["scanner_worker"]

    assert worker["environment"]["AEGIS_SEMGREP_UPLOAD_ROOT"] == (
        "/var/lib/aegis-semgrep/uploads,/app/e2e"
    )
    assert worker["environment"]["SEMGREP_CONFIG"] == (
        "${SEMGREP_CONFIG:-/app/e2e/semgrep-ci.yml}"
    )
    assert "./backend/e2e:/app/e2e:ro" in worker["volumes"]
    assert "./e2e:/app/e2e:ro" not in worker["volumes"]

    workspace = ROOT / "aegis-platform" / "backend" / "e2e"
    config = yaml.safe_load((workspace / "semgrep-ci.yml").read_text(encoding="utf-8"))
    target = workspace / "semgrep_target.py"
    assert config["rules"]
    assert target.is_file()
    compile(target.read_text(encoding="utf-8"), str(target), "exec")

    e2e = (ROOT / "aegis-platform" / "e2e" / "scanner_engines_e2e.py").read_text(encoding="utf-8")
    assert "{'path':'/app/e2e'}" in e2e


def test_development_compose_enables_only_the_built_in_single_label_lab() -> None:
    compose_path = ROOT / "aegis-platform" / "docker-compose.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    for service_name in ("fastapi", "celery_worker", "scanner_worker", "browser_worker"):
        environment = compose["services"][service_name]["environment"]
        assert environment["AUTHORIZED_SCAN_TARGETS"] == "${AUTHORIZED_SCAN_TARGETS:-aegis-scan-target}"
        assert environment["ALLOW_SINGLE_LABEL_SCAN_TARGETS"] == "${ALLOW_SINGLE_LABEL_SCAN_TARGETS:-1}"


def test_docker_env_example_uses_container_service_names() -> None:
    env_example = (ROOT / "aegis-platform" / "backend" / ".env.example").read_text(encoding="utf-8")

    assert "@postgres:5432/" in env_example
    assert "REDIS_URL=redis://redis:6379/0" in env_example
    assert "CELERY_BROKER_URL=redis://redis:6379/0" in env_example
    assert "CELERY_RESULT_BACKEND=redis://redis:6379/0" in env_example

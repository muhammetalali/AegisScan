"""اختبارات المرحلة 2 — البنية التحتية الجديدة (Protocols, Repositories, Registry)."""

import sqlite3

import pytest

from aegis.core.data_manager import DataManager
from aegis.core.repositories import EvidenceRepository, FindingRepository, ScanRepository
from aegis.core.capability_registry import CapabilityRegistry, EngineCapability, EngineType
from aegis.models.evidence import Evidence, EvidenceCategory, EvidenceType, hash_evidence_content, hash_evidence_legacy
from aegis.models.finding import Finding, Severity


# ─── Data Repositories ────────────────────────────────────────

def _make_ev(scan_id: str = "sc_r1", tool: str = "TestTool") -> dict:
    e = Evidence(
        scan_id=scan_id, source_tool=tool, evidence_type=EvidenceType.AST,
        category=EvidenceCategory.INJECTION,
        description="دليل اختباري طويل بما يكفي للتحقق من المستودعات",
    )
    return e.to_dict()


def test_evidence_repository_save_and_get():
    dm = DataManager(":memory:")
    repo = EvidenceRepository(dm)
    ev = _make_ev()
    eid = repo.save(ev)
    assert eid == ev["id"]
    results = repo.get_by_scan("sc_r1")
    assert len(results) == 1
    assert results[0]["id"] == ev["id"]
    assert repo.count("sc_r1") == 1
    dm.close()


def test_evidence_repository_by_hash():
    dm = DataManager(":memory:")
    repo = EvidenceRepository(dm)
    ev = _make_ev()
    repo.save(ev)
    found = repo.get_by_hash(ev["content_hash"])
    assert found is not None
    assert found["id"] == ev["id"]
    dm.close()


def test_original_schema_opens_before_legacy_hash_index_is_created(tmp_path):
    path = tmp_path / "original-schema.sqlite3"
    conn = sqlite3.connect(path)
    conn.executescript("""
    CREATE TABLE evidences (
        id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        source_tool TEXT NOT NULL,
        evidence_type TEXT NOT NULL,
        category TEXT DEFAULT 'unknown',
        description TEXT NOT NULL,
        location TEXT,
        raw_data TEXT,
        confidence_weight REAL DEFAULT 0.5,
        context TEXT DEFAULT '{}',
        content_hash TEXT,
        timestamp TIMESTAMP
    );
    CREATE INDEX idx_evidences_hash ON evidences(content_hash);
    """)
    conn.close()

    dm = DataManager(str(path))
    columns = {row[1] for row in dm._conn.execute("PRAGMA table_info(evidences)")}
    assert "legacy_content_hash" in columns
    dm.execute_query("SELECT content_hash, legacy_content_hash FROM evidences")
    dm.close()


def test_legacy_evidence_hash_migrates_with_backwards_lookup(tmp_path):
    from aegis.engines.operational.correlation import CorrelationEngine

    path = tmp_path / "legacy-evidence.sqlite3"
    dm = DataManager(str(path))
    ev = _make_ev()
    ev["raw_data"] = "persisted raw evidence"
    legacy_hash = hash_evidence_legacy(ev["source_tool"], ev["evidence_type"], ev["location"], ev["description"])
    dm.execute_write(
        """INSERT INTO evidences
        (id, scan_id, source_tool, evidence_type, category, description, location,
         raw_data, confidence_weight, context, content_hash, timestamp)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (ev["id"], ev["scan_id"], ev["source_tool"], ev["evidence_type"], ev["category"],
         ev["description"], ev["location"], ev["raw_data"], ev["confidence_weight"], "{}", legacy_hash, ev["timestamp"]),
    )
    dm.close()

    migrated = DataManager(str(path))
    repo = EvidenceRepository(migrated)
    canonical_hash = hash_evidence_content(ev["source_tool"], ev["evidence_type"], ev["location"], ev["description"], ev["raw_data"])
    by_new_hash = repo.get_by_hash(canonical_hash)
    by_legacy_hash = repo.get_by_hash(legacy_hash)
    assert by_new_hash is not None and by_new_hash["id"] == ev["id"]
    assert by_legacy_hash is not None and by_legacy_hash["id"] == ev["id"]
    assert by_new_hash["content_hash"] == canonical_hash
    assert by_new_hash["legacy_content_hash"] == legacy_hash

    current = dict(by_new_hash)
    legacy = dict(by_new_hash, content_hash=legacy_hash, legacy_content_hash=None)
    assert len(CorrelationEngine._deduplicate([legacy, current])) == 1
    changed = dict(current, id="ev_changed", raw_data="different raw evidence")
    assert len(CorrelationEngine._deduplicate([current, changed])) == 2
    migrated.close()


def test_finding_repository_save_and_get():
    dm = DataManager(":memory:")
    repo = FindingRepository(dm)
    ev1 = _make_ev(tool="Tool1")
    ev2 = _make_ev(tool="Tool2")
    dm.save_evidence(ev1)
    dm.save_evidence(ev2)
    f = Finding(
        scan_id="sc_r2", title="ثغرة اختبار للمستودع",
        severity=Severity.HIGH, confidence_score=0.8,
        description="ثغرة اختبارية للتحقق من مستودع الثغرات",
        evidence_ids=[ev1["id"], ev2["id"]],
    )
    fid = repo.save(f.to_dict())
    assert fid == f.id
    results = repo.get_by_scan("sc_r2")
    assert len(results) == 1
    dm.close()


def test_scan_repository():
    dm = DataManager(":memory:")
    repo = ScanRepository(dm)
    scan = {"id": "scan_1", "target": "test", "scan_type": "full"}
    repo.save(scan)
    found = repo.get("scan_1")
    assert found is not None
    assert found["target"] == "test"
    assert repo.count() == 1
    dm.close()


# ─── Capability Registry ──────────────────────────────────────

def test_registry_register_and_get():
    reg = CapabilityRegistry()
    cap = EngineCapability(
        name="AegisScan", version="0.2.0",
        engine_type=EngineType.INTELLIGENCE,
        description="Static code analysis",
    )
    reg.register(cap)
    assert reg.get("AegisScan") is cap
    assert len(reg.list_all()) == 1


def test_registry_list_by_type():
    reg = CapabilityRegistry()
    reg.register(EngineCapability(
        name="Scan1", version="1.0", engine_type=EngineType.INTELLIGENCE))
    reg.register(EngineCapability(
        name="Scan2", version="1.0", engine_type=EngineType.INTELLIGENCE))
    reg.register(EngineCapability(
        name="Corr1", version="1.0", engine_type=EngineType.CORRELATION))
    intel = reg.list_by_type(EngineType.INTELLIGENCE)
    assert len(intel) == 2
    corr = reg.list_by_type(EngineType.CORRELATION)
    assert len(corr) == 1


def test_registry_health_check():
    reg = CapabilityRegistry()
    reg.register(EngineCapability(
        name="E1", version="1.0", engine_type=EngineType.ANALYSIS, health="ok"))
    reg.register(EngineCapability(
        name="E2", version="1.0", engine_type=EngineType.ANALYSIS, health="degraded"))
    h = reg.health_check()
    assert h["E1"] == "ok"
    assert h["E2"] == "degraded"


def test_registry_summary():
    reg = CapabilityRegistry()
    reg.register(EngineCapability(
        name="A", version="1.0", engine_type=EngineType.INTELLIGENCE))
    reg.register(EngineCapability(
        name="B", version="2.0", engine_type=EngineType.CORRELATION))
    s = reg.summary()
    assert s["total"] == 2
    assert s["by_type"]["intelligence"] == 1
    assert s["by_type"]["correlation"] == 1


def test_registry_remove():
    reg = CapabilityRegistry()
    reg.register(EngineCapability(
        name="X", version="1.0", engine_type=EngineType.OFFENSIVE))
    assert reg.remove("X") is True
    assert reg.get("X") is None
    assert reg.remove("X") is False  # غير موجود


# ─── Engine Protocols (runtime_checkable) ──────────────────────

def test_engines_have_required_attributes():
    from aegis.engines.intelligence.aegis_scan import AegisScan
    from aegis.engines.intelligence.bte import BTE
    from aegis.engines.operational.correlation import CorrelationEngine
    from aegis.engines.operational.soc import SOCEngine

    # كل المحركات تملك name + الدوال الأساسية
    assert hasattr(AegisScan, "name")
    assert hasattr(AegisScan, "analyze_project")
    assert hasattr(BTE, "name")
    assert hasattr(BTE, "analyze_target")
    assert hasattr(CorrelationEngine, "name")
    assert hasattr(CorrelationEngine, "correlate_scan")
    assert hasattr(SOCEngine, "name")
    assert hasattr(SOCEngine, "build_story")

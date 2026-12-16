from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "aegis-platform/scripts/verify_postgres_restore.sh"


def test_create_database_failure_emits_sanitized_stage_and_actions_annotation(tmp_path: Path) -> None:
    backup = tmp_path / "backup.dump"
    backup.write_bytes(b"test-only-backup")
    Path(str(backup) + ".sha256").write_text("unused  backup.dump\n", encoding="utf-8")

    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    commands = {
        "createdb": "#!/bin/sh\nexit 1\n",
        "dropdb": "#!/bin/sh\nexit 0\n",
        "psql": "#!/bin/sh\nprintf 'role=test_role superuser=false createdb=false\\n'\n",
        "sha256sum": "#!/bin/sh\nexit 0\n",
    }
    for name, content in commands.items():
        executable = fake_bin / name
        executable.write_text(content, encoding="utf-8")
        executable.chmod(0o755)

    environment = os.environ.copy()
    environment.update(
        {
            "PATH": f"{fake_bin}:{environment['PATH']}",
            "PGHOST": "127.0.0.1",
            "PGPORT": "5432",
            "PGUSER": "test_role",
            "PGPASSWORD": "test-only-password",
            "GITHUB_ACTIONS": "true",
        }
    )
    result = subprocess.run(
        ["sh", str(SCRIPT), str(backup)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )

    assert result.returncode == 1
    assert "RESTORE_VERIFICATION=FAIL stage=create_database" in result.stderr
    assert "::error::Restore verification failed at stage=create_database" in result.stderr
    assert "role=test_role superuser=false createdb=false" in result.stderr
    assert "test-only-password" not in result.stderr

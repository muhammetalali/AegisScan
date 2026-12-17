from __future__ import annotations

import os
from pathlib import Path

import pytest

from fastapi_app.services import scanner_adapters


def _allow_root(tmp_path: Path) -> Path:
    root = tmp_path / 'uploads'
    root.mkdir(parents=True)
    return root


class TestValidateSemgrepLocalPath:
    def test_accepts_regular_file_inside_allowed_root(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        source = root / 'app.py'
        source.write_text('print("ok")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        result = scanner_adapters.validate_semgrep_local_path(str(source))

        assert result == str(source.resolve())

    def test_accepts_directory_inside_allowed_root(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        source = root / 'project'
        source.mkdir()
        (source / 'app.py').write_text('print("ok")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        result = scanner_adapters.validate_semgrep_local_path(str(source))

        assert result == str(source.resolve())

    def test_rejects_file_outside_allowed_root(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        outside = tmp_path / 'outside.py'
        outside.write_text('print("bad")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        with pytest.raises(ValueError, match='outside allowed roots'):
            scanner_adapters.validate_semgrep_local_path(str(outside))

    def test_rejects_path_with_parent_traversal(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        inner = root / 'bucket' / 'content'
        inner.mkdir(parents=True)
        (inner / 'app.py').write_text('print("ok")')
        outside = tmp_path / 'outside.py'
        outside.write_text('print("bad")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        traversal = inner / '..' / '..' / '..' / 'outside.py'
        with pytest.raises(ValueError, match='outside allowed roots'):
            scanner_adapters.validate_semgrep_local_path(str(traversal))

    def test_rejects_symlink(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        source = root / 'app.py'
        source.write_text('print("ok")')
        link = root / 'link.py'
        link.symlink_to(source)
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        with pytest.raises(ValueError, match='symlink'):
            scanner_adapters.validate_semgrep_local_path(str(link))

    def test_rejects_relative_allowed_root(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        source = root / 'app.py'
        source.write_text('print("ok")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', 'relative/uploads')

        with pytest.raises(ValueError, match='must be absolute'):
            scanner_adapters.validate_semgrep_local_path(str(source))

    def test_accepts_multiple_allowed_roots(self, monkeypatch, tmp_path):
        root_a = tmp_path / 'uploads_a'
        root_a.mkdir()
        root_b = tmp_path / 'uploads_b'
        root_b.mkdir()
        source = root_b / 'app.py'
        source.write_text('print("ok")')
        monkeypatch.setenv(
            'AEGIS_SEMGREP_UPLOAD_ROOT', f'{root_a},{root_b}'
        )

        result = scanner_adapters.validate_semgrep_local_path(str(source))

        assert result == str(source.resolve())

    def test_rejects_path_in_second_root_when_first_root_is_used(self, monkeypatch, tmp_path):
        root_a = tmp_path / 'uploads_a'
        root_a.mkdir()
        root_b = tmp_path / 'uploads_b'
        root_b.mkdir()
        outside = tmp_path / 'outside.py'
        outside.write_text('print("bad")')
        monkeypatch.setenv(
            'AEGIS_SEMGREP_UPLOAD_ROOT', f'{root_a},{root_b}'
        )

        with pytest.raises(ValueError, match='outside allowed roots'):
            scanner_adapters.validate_semgrep_local_path(str(outside))

    def test_explicit_allowed_roots_override_env(self, monkeypatch, tmp_path):
        root = _allow_root(tmp_path)
        outside = tmp_path / 'outside.py'
        outside.write_text('print("ok")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        result = scanner_adapters.validate_semgrep_local_path(
            str(outside), allowed_roots=(str(outside.parent),)
        )

        assert result == str(outside.resolve())


class TestToolAbstractionSemgrepPathConstraint:
    def test_semgrep_scanner_rejects_path_outside_allowed_root(self, monkeypatch, tmp_path):
        from fastapi_app.services.tool_abstraction import SemgrepCodeScanner, ToolRequest

        root = _allow_root(tmp_path)
        outside = tmp_path / 'outside.py'
        outside.write_text('print("bad")')
        monkeypatch.setenv('AEGIS_SEMGREP_UPLOAD_ROOT', str(root))

        scanner = SemgrepCodeScanner()
        request = ToolRequest(target=str(outside), authorized=True)
        with pytest.raises(ValueError, match='outside allowed roots'):
            scanner.run(request)

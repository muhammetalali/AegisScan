from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from fastapi_app.tasks import advanced_scans


@pytest.mark.parametrize(
    'repo_url',
    (
        'http://repo.example.test/org/repo.git',
        'ssh://git@repo.example.test/org/repo.git',
        'git@repo.example.test:org/repo.git',
        'file:///tmp/repo.git',
        'https://127.0.0.1/org/repo.git',
        'https://localhost/org/repo.git',
        'https://[::1]/org/repo.git',
        'https://oauth2:secret-value@repo.example.test/org/repo.git',
    ),
)
def test_git_checkout_rejects_insecure_schemes_and_url_credentials_without_execution(
    monkeypatch, repo_url
):
    run = Mock()
    monkeypatch.setattr(advanced_scans.subprocess, 'run', run)

    with pytest.raises(ValueError, match='HTTPS URL'):
        advanced_scans._git_checkout({'repo_url': repo_url})

    run.assert_not_called()


def test_git_checkout_rejects_arbitrary_secret_environment_configuration(monkeypatch):
    secret = 'test-only-secret-that-must-never-leak'
    monkeypatch.setenv('SECRET_KEY', secret)
    run = Mock()
    monkeypatch.setattr(advanced_scans.subprocess, 'run', run)

    with pytest.raises(ValueError, match='token_env authentication is not supported') as error:
        advanced_scans._git_checkout({
            'repo_url': 'https://repo.example.test/org/repo.git',
            'token_env': 'SECRET_KEY',
        })

    run.assert_not_called()
    assert secret not in str(error.value)


def test_git_checkout_uses_bounded_environment_and_no_secret_in_argv(monkeypatch):
    secret = 'ambient-secret-that-must-not-be-inherited'
    monkeypatch.setenv('SECRET_KEY', secret)
    monkeypatch.setenv('GIT_CONFIG_PARAMETERS', "'credential.helper=unexpected'")
    run = Mock(return_value=SimpleNamespace(returncode=0, stderr=''))
    monkeypatch.setattr(advanced_scans.subprocess, 'run', run)

    source, holder = advanced_scans._git_checkout({
        'repo_url': 'https://repo.example.test/org/repo.git',
        'branch': 'main',
    })
    try:
        argv = run.call_args.args[0]
        environment = run.call_args.kwargs['env']
        assert source.endswith('/repo')
        assert argv[argv.index('--') + 1] == 'https://repo.example.test/org/repo.git'
        assert secret not in ' '.join(argv)
        assert secret not in environment.values()
        assert 'SECRET_KEY' not in environment
        assert 'GIT_CONFIG_PARAMETERS' not in environment
        assert environment['GIT_ALLOW_PROTOCOL'] == 'https'
        assert environment['GIT_TERMINAL_PROMPT'] == '0'
        assert 'credential.helper=' in argv
        assert 'http.followRedirects=false' in argv
    finally:
        holder.cleanup()


def test_git_checkout_does_not_surface_remote_git_diagnostics(monkeypatch):
    diagnostic = 'remote echoed secret-value in a diagnostic'
    run = Mock(return_value=SimpleNamespace(returncode=128, stderr=diagnostic))
    monkeypatch.setattr(advanced_scans.subprocess, 'run', run)

    with pytest.raises(RuntimeError, match='^git clone failed$') as error:
        advanced_scans._git_checkout({'repo_url': 'https://repo.example.test/org/repo.git'})

    assert diagnostic not in str(error.value)
    assert 'secret-value' not in str(error.value)

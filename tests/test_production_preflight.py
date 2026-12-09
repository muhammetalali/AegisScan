import os
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

PATH = Path(__file__).parents[1] / "aegis-platform/scripts/production_preflight.py"
SPEC = spec_from_file_location("production_preflight", PATH)
assert SPEC and SPEC.loader
preflight = module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


def _private(path: Path, content: bytes) -> str:
    path.write_bytes(content)
    path.chmod(0o600)
    return str(path)


def valid_environment(tmp_path: Path) -> dict[str, str]:
    credentials = _private(
        tmp_path / "s3-credentials.json",
        b'{"access_key_id":"proof","secret_access_key":"proof-secret"}',
    )
    encryption_key = _private(
        tmp_path / "backup.key",
        b"0123456789abcdef0123456789abcdef",
    )
    alert_token = _private(tmp_path / "alert-receiver-token", b"t" * 64 + b"\n")
    runtime_uid = os.getuid() or 10001
    runtime_gid = os.getgid() or 10001
    if os.getuid() == 0:
        os.chown(credentials, runtime_uid, runtime_gid)
        os.chown(encryption_key, runtime_uid, runtime_gid)
    return {
        "DEBUG": "False",
        "SECRET_KEY": "django-" + "a" * 40,
        "JWT_SECRET_KEY": "jwt-" + "b" * 40,
        "CREDENTIAL_VAULT_KEYS": "Gda3DhfD-EcoacpdQeTFnHHH1Q_rxQZaUISBiMvSwUM=",
        "CREDENTIAL_FINGERPRINT_KEY": "fingerprint-" + "f" * 40,
        "POSTGRES_PASSWORD": "postgres-" + "c" * 40,
        "DATABASE_URL": "postgresql://aegis:secret@postgres:5432/aegisdb",
        "REDIS_URL": "redis://redis:6379/0",
        "CELERY_BROKER_URL": "redis://redis:6379/0",
        "CELERY_RESULT_BACKEND": "redis://redis:6379/1",
        "ALLOWED_HOSTS": "security.example.com",
        "AEGIS_PRODUCTION_DOMAIN": "security.example.com",
        "CORS_ALLOWED_ORIGINS": "https://security.example.com",
        "CSRF_TRUSTED_ORIGINS": "https://security.example.com",
        "AEGIS_SCAN_SCOPE_MODE": "asset-authorization",
        "AEGIS_LAB_NETWORK_CIDRS": "192.168.49.0/24,100.116.78.94/32",
        "AUTHORIZED_SCAN_TARGETS": "authorized.example.com,203.0.113.10",
        "AEGIS_RECON_PROVIDER": "default-kali",
        "AEGIS_RECON_LEGACY_DISABLED": "true",
        "AEGIS_KALI_RECON_CANARY_BPS": "0",
        "AEGIS_KALI_RECON_IMAGE": "ghcr.io/aegisscan/kali-recon@sha256:" + "e" * 64,
        "AEGIS_KALI_RECON_URL": "http://127.0.0.1:18765",
        "AEGIS_KALI_RECON_AUTH_TOKEN": "a" * 64,
        "AEGIS_KALI_RECON_EXPECTED_RUNNER_VERSION": "0.1.0",
        "AEGIS_KALI_RECON_EXPECTED_BUILD_COMMIT": "b" * 40,
        "AEGIS_KALI_RECON_EXPECTED_BASE_IMAGE_DIGEST": "sha256:" + "c" * 64,
        "AEGIS_KALI_RECON_EXPECTED_TOOL_MANIFEST_DIGEST": "sha256:" + "d" * 64,
        "AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST": "sha256:" + "e" * 64,
        "AEGIS_KALI_RECON_EXPECTED_RUNTIME_MANIFEST_DIGEST": "sha256:" + "f" * 64,
        "ALERT_WEBHOOK_URL": "https://security.example.com:8443/_aegis/alerts",
        "AEGIS_ALERT_RECEIVER_TOKEN_FILE": alert_token,
        "AEGIS_REMOTE_BACKUP_ENABLED": "true",
        "AEGIS_BACKUP_S3_ENDPOINT": "https://backups.example.com",
        "AEGIS_BACKUP_S3_REGION": "us-east-1",
        "AEGIS_BACKUP_S3_BUCKET": "aegisscan-production-backups",
        "AEGIS_BACKUP_S3_PREFIX": "aegisscan/postgres",
        "AEGIS_BACKUP_S3_ADDRESSING_STYLE": "path",
        "AEGIS_BACKUP_REQUIRE_VERSIONING": "true",
        "AEGIS_BACKUP_INTERVAL_SECONDS": "86400",
        "AEGIS_BACKUP_RUNTIME_UID": str(runtime_uid),
        "AEGIS_BACKUP_RUNTIME_GID": str(runtime_gid),
        "AEGIS_BACKUP_S3_CREDENTIALS_FILE": credentials,
        "AEGIS_BACKUP_ENCRYPTION_KEY_FILE": encryption_key,
    }


def test_accepts_explicit_non_default_production_configuration(tmp_path: Path):
    assert preflight.validate(valid_environment(tmp_path), tmp_path, check_tls=False) == []


def test_rejects_default_secrets_insecure_origins_dangerous_targets_and_alert_route(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment.update({
        "SECRET_KEY": "change-me",
        "JWT_SECRET_KEY": "change-me",
        "POSTGRES_PASSWORD": "password",
        "ALLOWED_HOSTS": "*",
        "CORS_ALLOWED_ORIGINS": "http://localhost",
        "CSRF_TRUSTED_ORIGINS": "http://localhost",
        "AUTHORIZED_SCAN_TARGETS": "127.0.0.1,169.254.169.254",
        "ALERT_WEBHOOK_URL": "http://127.0.0.1/hook",
    })
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert len(failures) >= 8
    assert any("distinct" in failure for failure in failures)
    assert any("AUTHORIZED_SCAN_TARGETS" in failure for failure in failures)
    assert any("ALERT_WEBHOOK_URL" in failure for failure in failures)


def test_rejects_invalid_or_unbounded_lab_networks(tmp_path: Path):
    for value in ("0.0.0.0/0", "8.8.8.0/24", "not-a-cidr"):
        environment = valid_environment(tmp_path)
        environment["AEGIS_LAB_NETWORK_CIDRS"] = value
        failures = preflight.validate(environment, tmp_path, check_tls=False)
        assert any("AEGIS_LAB_NETWORK_CIDRS" in failure for failure in failures), value


def test_rejects_webhook_credentials_fragment_and_link_local_destination(tmp_path: Path):
    for webhook in (
        "https://user:pass@alerts.example.com/hook",
        "https://alerts.example.com/hook#secret",
        "https://169.254.169.254/hook",
    ):
        environment = valid_environment(tmp_path)
        environment["ALERT_WEBHOOK_URL"] = webhook
        failures = preflight.validate(environment, tmp_path, check_tls=False)
        assert any("ALERT_WEBHOOK_URL" in failure for failure in failures), webhook


def test_accepts_authenticated_internal_alert_receiver(tmp_path: Path):
    environment = valid_environment(tmp_path)
    token = _private(tmp_path / "alert-receiver-token", b"t" * 64 + b"\n")
    environment.update({
        "AEGIS_PRODUCTION_DOMAIN": "security.example.com",
        "ALERT_WEBHOOK_URL": "https://security.example.com:8443/_aegis/alerts",
        "AEGIS_ALERT_RECEIVER_TOKEN_FILE": token,
    })
    assert preflight.validate(environment, tmp_path, check_tls=False) == []


def test_rejects_external_or_public_port_alert_receiver(tmp_path: Path):
    for webhook in (
        "https://alerts.example.com/aegis",
        "https://security.example.com/_aegis/alerts",
        "https://security.example.com:9443/_aegis/alerts",
    ):
        environment = valid_environment(tmp_path)
        environment["ALERT_WEBHOOK_URL"] = webhook
        failures = preflight.validate(environment, tmp_path, check_tls=False)
        assert any("authenticated internal HTTPS receiver" in failure for failure in failures), webhook


def test_internal_alert_receiver_rejects_missing_or_public_token(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment.update({
        "AEGIS_PRODUCTION_DOMAIN": "security.example.com",
        "ALERT_WEBHOOK_URL": "https://security.example.com:8443/_aegis/alerts",
        "AEGIS_ALERT_RECEIVER_TOKEN_FILE": str(tmp_path / "missing-token"),
    })
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("AEGIS_ALERT_RECEIVER_TOKEN_FILE" in failure for failure in failures)

    token = Path(tmp_path / "alert-receiver-token")
    token.write_bytes(b"t" * 64)
    token.chmod(0o644)
    environment["AEGIS_ALERT_RECEIVER_TOKEN_FILE"] = str(token)
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("0600" in failure for failure in failures)


def test_rejects_missing_malformed_or_reused_credential_vault_keys(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["CREDENTIAL_VAULT_KEYS"] = "not-a-valid-fernet-key"
    environment["CREDENTIAL_FINGERPRINT_KEY"] = environment["SECRET_KEY"]
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("CREDENTIAL_VAULT_KEYS" in failure for failure in failures)
    assert any("CREDENTIAL_FINGERPRINT_KEY must be distinct" in failure for failure in failures)

    environment = valid_environment(tmp_path)
    environment["CREDENTIAL_VAULT_KEYS"] = ""
    environment["CREDENTIAL_FINGERPRINT_KEY"] = "short"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("CREDENTIAL_VAULT_KEYS" in failure for failure in failures)
    assert any("CREDENTIAL_FINGERPRINT_KEY" in failure for failure in failures)


def test_rejects_missing_tls_material(tmp_path: Path):
    failures = preflight.validate(valid_environment(tmp_path), tmp_path, check_tls=True)
    assert "TLS fullchain.pem and privkey.pem must both exist" in failures


def test_rejects_missing_or_insecure_remote_backup_configuration(tmp_path: Path):
    environment = valid_environment(tmp_path)
    key = Path(environment["AEGIS_BACKUP_ENCRYPTION_KEY_FILE"])
    key.chmod(0o644)
    environment.update({
        "AEGIS_BACKUP_S3_ENDPOINT": "http://127.0.0.1:9000",
        "AEGIS_BACKUP_S3_BUCKET": "INVALID_BUCKET",
        "AEGIS_BACKUP_S3_PREFIX": "../escape",
        "AEGIS_BACKUP_REQUIRE_VERSIONING": "false",
        "AEGIS_BACKUP_INTERVAL_SECONDS": "30",
    })
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("AEGIS_BACKUP_S3_ENDPOINT" in failure for failure in failures)
    assert any("AEGIS_BACKUP_S3_BUCKET" in failure for failure in failures)
    assert any("AEGIS_BACKUP_S3_PREFIX" in failure for failure in failures)
    assert any("AEGIS_BACKUP_REQUIRE_VERSIONING" in failure for failure in failures)
    assert any("AEGIS_BACKUP_INTERVAL_SECONDS" in failure for failure in failures)
    assert any("AEGIS_BACKUP_ENCRYPTION_KEY_FILE" in failure for failure in failures)


def test_rejects_disabled_remote_backup(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_REMOTE_BACKUP_ENABLED"] = "false"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_REMOTE_BACKUP_ENABLED must be explicitly true" in failures


def _enable_valid_recon_canary(environment: dict[str, str]) -> None:
    image_digest = "sha256:" + "e" * 64
    environment.update({
        "AEGIS_RECON_PROVIDER": "canary",
        "AEGIS_KALI_RECON_CANARY_BPS": "2500",
        "AEGIS_KALI_RECON_IMAGE": "ghcr.io/aegisscan/kali-recon@" + image_digest,
        "AEGIS_KALI_RECON_URL": "http://127.0.0.1:18765",
        "AEGIS_KALI_RECON_AUTH_TOKEN": "a" * 64,
        "AEGIS_KALI_RECON_EXPECTED_RUNNER_VERSION": "0.1.0",
        "AEGIS_KALI_RECON_EXPECTED_BUILD_COMMIT": "b" * 40,
        "AEGIS_KALI_RECON_EXPECTED_BASE_IMAGE_DIGEST": "sha256:" + "c" * 64,
        "AEGIS_KALI_RECON_EXPECTED_TOOL_MANIFEST_DIGEST": "sha256:" + "d" * 64,
        "AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST": image_digest,
        "AEGIS_KALI_RECON_EXPECTED_RUNTIME_MANIFEST_DIGEST": "sha256:" + "f" * 64,
    })


def test_recon_canary_production_preflight_is_retired(tmp_path: Path):
    environment = valid_environment(tmp_path)
    _enable_valid_recon_canary(environment)
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_RECON_PROVIDER must be default-kali after M6 legacy Recon retirement" in failures


def test_default_kali_production_preflight_accepts_only_complete_pinned_rollout(tmp_path: Path):
    environment = valid_environment(tmp_path)
    assert preflight.validate(environment, tmp_path, check_tls=False) == []

    environment["AEGIS_KALI_RECON_CANARY_BPS"] = "1"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_KALI_RECON_CANARY_BPS must be 0 while AEGIS_RECON_PROVIDER=default-kali" in failures


def test_recon_canary_zero_is_not_a_current_release_rollback_path(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_RECON_PROVIDER"] = "canary"
    environment["AEGIS_KALI_RECON_CANARY_BPS"] = "0"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_RECON_PROVIDER must be default-kali after M6 legacy Recon retirement" in failures


def test_recon_production_preflight_rejects_raw_kali_override_and_invalid_canary(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_RECON_PROVIDER"] = "kali"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_RECON_PROVIDER must be default-kali after M6 legacy Recon retirement" in failures

    for invalid in ("-1", "2501", "1.5", "00", ""):
        environment = valid_environment(tmp_path)
        environment["AEGIS_RECON_PROVIDER"] = "canary"
        environment["AEGIS_KALI_RECON_CANARY_BPS"] = invalid
        failures = preflight.validate(environment, tmp_path, check_tls=False)
        assert "AEGIS_RECON_PROVIDER must be default-kali after M6 legacy Recon retirement" in failures


def test_active_default_kali_requires_complete_loopback_trust_anchor(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_KALI_RECON_URL"] = "http://kali-recon:18765"
    environment["AEGIS_KALI_RECON_AUTH_TOKEN"] = "short"
    environment["AEGIS_KALI_RECON_EXPECTED_BUILD_COMMIT"] = "not-a-commit"
    environment["AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST"] = "sha256:short"

    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("AEGIS_KALI_RECON_URL" in failure for failure in failures)
    assert any("AEGIS_KALI_RECON_AUTH_TOKEN" in failure for failure in failures)
    assert any("AEGIS_KALI_RECON_EXPECTED_BUILD_COMMIT" in failure for failure in failures)
    assert any("AEGIS_KALI_RECON_EXPECTED_IMAGE_DIGEST" in failure for failure in failures)


def test_legacy_recon_mode_is_rejected_after_retirement(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_RECON_PROVIDER"] = "legacy"
    environment["AEGIS_KALI_RECON_CANARY_BPS"] = "100"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_RECON_PROVIDER must be default-kali after M6 legacy Recon retirement" in failures


def test_default_kali_rejects_missing_retirement_lock(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AEGIS_RECON_LEGACY_DISABLED"] = "false"
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert "AEGIS_RECON_LEGACY_DISABLED must be explicitly true after M6 retirement" in failures


def test_asset_authorization_scope_rejects_missing_production_alert_webhook(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment["AUTHORIZED_SCAN_TARGETS"] = ""
    environment["ALERT_WEBHOOK_URL"] = ""
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("ALERT_WEBHOOK_URL" in failure for failure in failures)


def test_preflight_rejects_missing_asset_authorization_scope_mode(tmp_path: Path):
    environment = valid_environment(tmp_path)
    environment.pop("AEGIS_SCAN_SCOPE_MODE")
    failures = preflight.validate(environment, tmp_path, check_tls=False)
    assert any("AEGIS_SCAN_SCOPE_MODE" in failure for failure in failures)

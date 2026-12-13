from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).parents[1]
DOCKERFILE = ROOT / "aegis-platform/kali/Dockerfile.base"
PROFILES = ROOT / "aegis-platform/kali/Dockerfile.profiles"


def test_kali_foundation_pins_direct_dependency_boundary() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "kalilinux/kali-rolling@sha256:" in text
    for pin in (
        "ca-certificates=20261130", "coreutils=9.12-0.3", "jq=1.8.2-1",
        "procps=2:4.0.7-1.1", "python3=3.14.8-1", "tini=0.19.0-6+b3",
    ):
        assert pin in text
    assert text.count("dpkg-query -W") >= 6


def test_kali_foundation_does_not_pin_transitive_dependency_graph() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    for package in (
        "libexpat1=", "libffi8=", "libjq1=", "libncursesw6=", "libonig5=",
        "libproc2-1=", "libpython3-stdlib=", "libpython3.14-minimal=",
        "libpython3.14-stdlib=", "libreadline8t64=", "libsqlite3-0=", "openssl=",
        "python3-minimal=", "python3.14=", "python3.14-minimal=", "readline-common=",
    ):
        assert package not in text

def test_kali_foundation_switches_to_official_last_snapshot_before_refresh() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "AEGIS_KALI_APT_SUITE=kali-last-snapshot" in text
    assert "Suites: kali-last-snapshot" in text
    assert "kali-last-snapshot" in text
    snapshot_switch = text.index("kali-last-snapshot")
    apt_refresh = text.index("apt-get update")
    assert snapshot_switch < apt_refresh
    assert "refusing repository fallback" in text
    assert '"apt_suite":os.environ["AEGIS_KALI_APT_SUITE"]' in text


def test_kali_foundation_rejects_rolling_suite_after_snapshot_switch() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "! grep -Eq" in text
    assert "kali-rolling" in text
    assert "/etc/apt/sources.list.d" in text


def test_kali_foundation_uses_direct_authenticated_https_archive() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "URIs: https://archive.kali.org/kali/" in text
    assert "https://archive.kali.org/kali/" in text
    assert r"kali\\.download" not in text
    assert "https://kali.download/kali/" not in text
    assert "Acquire::https::CAInfo" in text
    assert "test -s /etc/ssl/certs/ca-certificates.crt" in text
    assert "refusing repository fallback" in text
    assert "kali-last-snapshot" in text


def test_web_profile_uses_kali_tls_perl_package_with_matching_abi() -> None:
    text = PROFILES.read_text(encoding="utf-8")
    assert "perl=5.44.0-3" in text
    assert "libnet-ssleay-perl=1.96-2+b1" in text
    assert "dpkg-query -W -f='${Version}' libnet-ssleay-perl" in text
    assert '= "1.96-2+b1"' in text
    assert "perl -MNet::SSLeay -e 1" in text
    assert "snapshot.debian.org/file/02a5fe4cfa437be95b886c42ba1043fdc480978a" not in text
    assert "libnet-ssleay-perl_1.96-2_amd64.deb" not in text
    assert "sha256:72981b62a6d2b999a35d0f2836fde79689e9020f9fe1fd57139c52259d4c405d" not in text
    assert "/tmp/libnet-ssleay-perl.deb" not in text



def test_kali_foundation_avoids_full_usr_copyup_on_hosted_runners() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    # Rewriting every /usr inode forces large overlay copy-up; the
    # metadata needed for reproducible direct-dependency audit remains.
    assert 'find /etc /usr /var -xdev' not in text
    assert 'find /etc /home /opt /workspace /artifacts /var -xdev' not in text
    assert 'find /etc/apt /var/lib/dpkg -xdev' in text
    assert 'test "$(dpkg-query -W' in text

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlparse

from .scope_authorization import require_authorized_target


@dataclass
class ScanResult:
    tool: str
    target: str
    exit_code: int
    stdout: str
    stderr: str


class ScannerExecutionCancelled(RuntimeError):
    pass


_HOST_RE = re.compile(r'^[A-Za-z0-9.-]+$')
_INTERFACE_RE = re.compile(r'^[A-Za-z0-9_.:-]{1,15}$')
_MAC_RE = re.compile(r'^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$')
_URL_SCHEMES = {'http', 'https'}
_DEFAULT_NUCLEI_TEMPLATES = '/opt/nuclei-templates'


def validate_authorized_target(target: str) -> str:
    value = target.strip()
    if not value or len(value) > 253 or any(c in value for c in '\r\n\x00'):
        raise ValueError('Invalid scan target')
    if '://' not in value and '/' in value:
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            raise ValueError('Invalid network scan target') from None
    parsed = urlparse(value if '://' in value else f'//{value}')
    if parsed.scheme and parsed.scheme not in _URL_SCHEMES:
        raise ValueError('Unsupported target URL scheme')
    host = parsed.hostname or value
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.fullmatch(host) or host.startswith('.') or host.endswith('.'):
            raise ValueError('Invalid scan target')
    return host


def validate_authorized_web_target(target: str) -> str:
    value = target.strip()
    parsed = urlparse(value)
    if parsed.scheme not in _URL_SCHEMES or not parsed.hostname:
        raise ValueError('A web scan requires an http/https URL')
    validate_authorized_target(parsed.hostname)
    return value


def validate_code_target(target: str) -> str:
    value = target.strip()
    if not value or '\x00' in value:
        raise ValueError('Invalid code scan target')
    candidate = Path(value).expanduser()
    if candidate.is_symlink():
        raise ValueError('Code scan target must not be a symlink')
    path = candidate.resolve()
    if not path.exists():
        raise ValueError(f'Code scan target does not exist: {path}')
    if not path.is_dir() and not path.is_file():
        raise ValueError('Code scan target must be a regular file or directory')
    return str(path)


def _get_semgrep_allowed_roots() -> tuple[Path, ...]:
    raw = os.getenv('AEGIS_SEMGREP_UPLOAD_ROOT', '/var/lib/aegis-semgrep/uploads')
    roots: list[Path] = []
    for item in raw.split(','):
        item = item.strip()
        if not item:
            continue
        candidate = Path(item).expanduser()
        if not candidate.is_absolute():
            raise ValueError(f'Semgrep allowed root must be absolute: {item}')
        roots.append(candidate.resolve())
    if not roots:
        raise ValueError('No Semgrep allowed roots configured')
    return tuple(roots)


def validate_semgrep_local_path(target: str, *, allowed_roots: tuple[str, ...] | None = None) -> str:
    """Validate a local Semgrep path is within explicit allowed roots.

    Rejects symlinks, parent-directory traversal (..), and any path that
    resolves outside the configured upload roots.  Git-clone snapshots are
    validated separately via :func:`validate_code_target` and must not be
    passed through this helper.
    """
    path_str = validate_code_target(target)
    path = Path(path_str)

    if allowed_roots is not None:
        roots = tuple(Path(r).resolve() for r in allowed_roots)
    else:
        roots = _get_semgrep_allowed_roots()

    for root in roots:
        try:
            path.relative_to(root)
            return str(path)
        except ValueError:
            continue
    raise ValueError(f'Semgrep local path is outside allowed roots: {path}')


def _validate_masscan_interface(value: str) -> str:
    interface = value.strip()
    if not _INTERFACE_RE.fullmatch(interface):
        raise ValueError('Invalid Masscan network interface')
    return interface


def _validate_masscan_ipv4(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        raise ValueError('Invalid Masscan adapter IPv4 address') from None
    if address.version != 4:
        raise ValueError('Masscan adapter address must be IPv4')
    return str(address)


def _validate_masscan_mac(value: str, *, field: str) -> str:
    mac = value.strip()
    if not _MAC_RE.fullmatch(mac):
        raise ValueError(f'Invalid Masscan {field} MAC address')
    return mac.replace('-', ':').lower()


def _terminate_process_group(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=5)


def _run_controlled(
    argv: Sequence[str],
    *,
    tool: str,
    target: str,
    timeout: int,
    state_getter: Callable[[], str],
    poll_interval: float = 1.0,
) -> ScanResult:
    process = subprocess.Popen(
        list(argv),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        shell=False,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    paused = False
    try:
        while True:
            state = str(state_getter())
            if state == 'cancelled':
                _terminate_process_group(process)
                raise ScannerExecutionCancelled(f'{tool} execution cancelled')
            if state == 'paused' and not paused and process.poll() is None:
                os.killpg(process.pid, signal.SIGSTOP)
                paused = True
            elif state != 'paused' and paused and process.poll() is None:
                os.killpg(process.pid, signal.SIGCONT)
                paused = False
            if paused and process.poll() is None:
                sleep_for=max(0.01,min(poll_interval,1.0))
                time.sleep(sleep_for)
                deadline += sleep_for
                continue
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                _terminate_process_group(process)
                raise subprocess.TimeoutExpired(list(argv), timeout)
            try:
                stdout, stderr = process.communicate(timeout=min(poll_interval, remaining))
                return ScanResult(tool, target, process.returncode or 0, stdout, stderr)
            except subprocess.TimeoutExpired:
                continue
    except BaseException:
        if process.poll() is None:
            _terminate_process_group(process)
        raise


def run_nmap(
    target: str,
    timeout: int = 300,
    state_getter: Callable[[], str] | None = None,
    *,
    approved_target: str | None = None,
    approved_addresses: tuple[str, ...] = (),
) -> ScanResult:
    host = validate_authorized_target(target)
    if approved_target is None and not approved_addresses:
        require_authorized_target(host, resolve_dns=True)
    else:
        require_authorized_target(
            host,
            resolve_dns=True,
            approved_target=approved_target,
            approved_addresses=approved_addresses,
        )
    executable = shutil.which('nmap')
    if not executable:
        raise RuntimeError('Nmap is not installed on the worker')
    argv = [executable, '-Pn', '-sV', '-oX', '-', '--', host]
    if state_getter is not None:
        return _run_controlled(argv, tool='nmap', target=host, timeout=timeout, state_getter=state_getter)
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    return ScanResult('nmap', host, completed.returncode, completed.stdout, completed.stderr)


def run_masscan(
    target: str,
    ports: str = '1-65535',
    rate: int = 1000,
    timeout: int = 300,
    state_getter: Callable[[], str] | None = None,
    *,
    interface: str | None = None,
    adapter_ip: str | None = None,
    adapter_mac: str | None = None,
    router_mac: str | None = None,
) -> ScanResult:
    host = validate_authorized_target(target)
    require_authorized_target(host, resolve_dns=True)
    if rate <= 0:
        raise ValueError('Masscan rate must be positive')
    executable = shutil.which('masscan')
    if not executable:
        raise RuntimeError('Masscan is not installed on the worker')
    argv = [executable, host, '-p', ports, '--rate', str(rate)]
    if interface is not None:
        argv.extend(['--adapter', _validate_masscan_interface(interface)])
    if adapter_ip is not None:
        argv.extend(['--adapter-ip', _validate_masscan_ipv4(adapter_ip)])
    if adapter_mac is not None:
        argv.extend(['--adapter-mac', _validate_masscan_mac(adapter_mac, field='adapter')])
    if router_mac is not None:
        argv.extend(['--router-mac', _validate_masscan_mac(router_mac, field='router')])
    argv.extend(['--output-format', 'json', '--output-filename', '-'])
    if state_getter is not None:
        return _run_controlled(argv, tool='masscan', target=host, timeout=timeout, state_getter=state_getter)
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    return ScanResult('masscan', host, completed.returncode, completed.stdout, completed.stderr)


def run_nuclei(target: str, timeout: int = 600, state_getter: Callable[[], str] | None = None) -> ScanResult:
    url = validate_authorized_web_target(target)
    require_authorized_target(url, url=True, resolve_dns=True)
    executable = shutil.which('nuclei')
    if not executable:
        raise RuntimeError('Nuclei is not installed on the worker')

    templates_dir = os.getenv('NUCLEI_TEMPLATES_DIR', _DEFAULT_NUCLEI_TEMPLATES)
    templates_path = Path(templates_dir)
    if not templates_path.is_dir():
        raise RuntimeError(f'Nuclei templates directory is missing: {templates_dir}')

    # Nuclei supports -dr/--disable-redirects. Redirects are disabled so an
    # authorized URL cannot pivot the scanner to a different egress target.
    argv = [executable, '-u', url, '-t', str(templates_path), '-jsonl', '-silent', '-no-color', '-dr']
    if state_getter is not None:
        return _run_controlled(argv, tool='nuclei', target=url, timeout=timeout, state_getter=state_getter)
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    return ScanResult('nuclei', url, completed.returncode, completed.stdout, completed.stderr)


def run_semgrep(target: str, timeout: int = 600, state_getter: Callable[[], str] | None = None) -> ScanResult:
    """Run the internal primitive after the caller establishes path provenance.

    Client-originated local paths pass through ``validate_semgrep_local_path``;
    isolated git snapshots intentionally use ``validate_code_target`` instead.
    """
    path = validate_code_target(target)
    executable = shutil.which('semgrep')
    if not executable:
        raise RuntimeError('Semgrep is not installed on the worker')
    argv = [executable, '--config', os.getenv('SEMGREP_CONFIG', 'p/default'), '--json', '--error', '--no-git-ignore', path]
    if state_getter is not None:
        return _run_controlled(argv, tool='semgrep', target=path, timeout=timeout, state_getter=state_getter)
    completed = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    return ScanResult('semgrep', path, completed.returncode, completed.stdout, completed.stderr)

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable

from .scanner_adapters import ScanResult, run_masscan, run_nmap, run_nuclei, run_semgrep, validate_authorized_target, validate_authorized_web_target, validate_semgrep_local_path


@dataclass(frozen=True)
class ToolRequest:
    target: str
    authorized: bool
    options: dict[str, Any] = field(default_factory=dict)
    approved_target: str | None = None
    approved_addresses: tuple[str, ...] = ()


class SecurityTool(ABC):
    category: str = 'generic'
    name: str = 'generic'

    @abstractmethod
    def run(self, request: ToolRequest, timeout: int = 300, state_getter: Callable[[], str] | None = None) -> ScanResult:
        raise NotImplementedError

    def validate(self, request: ToolRequest) -> str:
        if request.authorized is not True:
            raise PermissionError('Execution blocked: target is not explicitly authorized')
        return validate_authorized_target(request.target)


class NetworkScanner(SecurityTool): category = 'network'
class WebScanner(SecurityTool): category = 'web'
class CodeScanner(SecurityTool): category = 'code'
class ADScanner(SecurityTool): category = 'active_directory'


class ExploitationFramework(SecurityTool):
    category = 'exploitation'


class NmapNetworkScanner(NetworkScanner):
    name = 'nmap'
    def run(self, request: ToolRequest, timeout: int = 300, state_getter: Callable[[], str] | None = None) -> ScanResult:
        return run_nmap(
            self.validate(request),
            timeout=timeout,
            state_getter=state_getter,
            approved_target=request.approved_target,
            approved_addresses=request.approved_addresses,
        )


class MasscanNetworkScanner(NetworkScanner):
    name = 'masscan'
    def run(self, request: ToolRequest, timeout: int = 300, state_getter: Callable[[], str] | None = None) -> ScanResult:
        target = self.validate(request)
        return run_masscan(target, ports=str(request.options.get('ports', '1-65535')), rate=int(request.options.get('rate', 1000)), timeout=timeout, state_getter=state_getter)


class NucleiWebScanner(WebScanner):
    name = 'nuclei'
    def run(self, request: ToolRequest, timeout: int = 600, state_getter: Callable[[], str] | None = None) -> ScanResult:
        if request.authorized is not True: raise PermissionError('Execution blocked: target is not explicitly authorized')
        return run_nuclei(validate_authorized_web_target(request.target), timeout=timeout, state_getter=state_getter)


class SemgrepCodeScanner(CodeScanner):
    name = 'semgrep'
    def run(self, request: ToolRequest, timeout: int = 600, state_getter: Callable[[], str] | None = None) -> ScanResult:
        if request.authorized is not True: raise PermissionError('Execution blocked: target is not explicitly authorized')
        return run_semgrep(validate_semgrep_local_path(request.target), timeout=timeout, state_getter=state_getter)


class UnsupportedADScanner(ADScanner):
    name = 'ad-provider-not-configured'
    def run(self, request: ToolRequest, timeout: int = 300, state_getter: Callable[[], str] | None = None) -> ScanResult:
        self.validate(request)
        raise RuntimeError('No real Active Directory scanner provider is configured')


class SafeExploitationAssessment(ExploitationFramework):
    name = 'safe-exploitation-assessment'
    def run(self, request: ToolRequest, timeout: int = 300, state_getter: Callable[[], str] | None = None) -> ScanResult:
        self.validate(request)
        raise RuntimeError('Exploit execution is disabled; use a dedicated approved validation provider')


TOOL_REGISTRY: dict[str, SecurityTool] = {
    'nmap': NmapNetworkScanner(),
    'masscan': MasscanNetworkScanner(),
    'nuclei': NucleiWebScanner(),
    'semgrep': SemgrepCodeScanner(),
    'ad': UnsupportedADScanner(),
    'exploitation': SafeExploitationAssessment(),
}


def get_tool(name: str) -> SecurityTool:
    try:
        return TOOL_REGISTRY[name]
    except KeyError as exc:
        raise ValueError(f'Unknown security tool: {name}') from exc

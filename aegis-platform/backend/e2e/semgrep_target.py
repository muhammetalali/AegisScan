"""Controlled, side-effect-free target for the real Semgrep CI engine test."""


def normalize_controlled_target(value: str) -> str:
    """Return deterministic input without matching the CI no-op rule."""
    return value.strip()

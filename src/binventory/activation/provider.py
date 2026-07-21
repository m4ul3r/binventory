"""Provider protocol + registry.

A provider parses ONE activation mechanism into the normalized model. Keyed to a
mechanism, not a firmware, so a single provider is reused across every image that
uses it. Providers self-register at import time via ``register(...)``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import ClassVar, Protocol, runtime_checkable

from .model import ProviderResult
from .resolver import ExecResolver


@dataclass
class ProviderContext:
    rootfs: Path
    resolver: ExecResolver
    # Populated before residual-phase providers run: binary ids already claimed by a
    # structured provider, so the fallback only scans the unexplained binaries.
    claimed_binary_ids: set[int] = field(default_factory=set)


@runtime_checkable
class ActivationProvider(Protocol):
    name: ClassVar[str]
    phase: ClassVar[str]  # "structured" runs first; "residual" runs after (sees claimed set)

    def detect(self, ctx: ProviderContext) -> float:
        """Return 0..1 confidence that this mechanism is present in the rootfs."""
        ...

    def parse(self, ctx: ProviderContext) -> ProviderResult:
        ...


_REGISTRY: list[ActivationProvider] = []


def register(provider: ActivationProvider) -> ActivationProvider:
    _REGISTRY.append(provider)
    return provider


def all_providers() -> list[ActivationProvider]:
    return list(_REGISTRY)


def providers_for_phase(phase: str) -> list[ActivationProvider]:
    return [p for p in _REGISTRY if getattr(p, "phase", "structured") == phase]

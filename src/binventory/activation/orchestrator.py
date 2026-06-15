"""Run all detected providers, build the normalized activation graph, persist it,
and return a coverage report.

Two phases:
  1. structured — systemd, dbus, (future: sysv, procd, inetd, android, vendor ...).
     Each emits nodes/edges; the union of their resolved binaries is the "claimed" set.
  2. residual   — the reference-scan fallback, which sees the claimed set and only
     touches the binaries nobody explained.

Cross-provider edges work because nodes share a ``key`` namespace (a dbus file's
``SystemdService=foo.service`` resolves to the systemd provider's ``foo.service`` node).
"""

from __future__ import annotations

from pathlib import Path

from . import providers as _providers  # noqa: F401  (import triggers registration)
from . import store
from .model import CoverageEntry, NodeKind
from .provider import ProviderContext, providers_for_phase
from .resolver import ExecResolver

# exec targets that mean "no real process here" (dbus activation placeholders)
_PLACEHOLDER_BASENAMES = {"false", "true"}


def _is_placeholder(exec_path) -> bool:
    return not exec_path or exec_path.rsplit("/", 1)[-1] in _PLACEHOLDER_BASENAMES


def _postprocess(nodes, edges) -> None:
    """Cross-provider linking, run after all structured providers.

    (1) dbus exec inheritance: a dbus activation node carries a placeholder
        ``Exec=/bin/false`` and delegates to a systemd unit. Match the dbus node's
        bus name to the systemd service's ``BusName=`` and inherit the real exec +
        run-as, so the bus name resolves to its backing daemon, not ``bin/false``.
    (2) alias canonicalization: rewrite edge targets that name a systemd ``Alias=``
        to the canonical unit, so a ``SystemdService=<alias>`` reference lands on the
        real unit node instead of a synthetic stub.
    """
    by_busname = {}
    alias_to_canonical = {}
    for n in nodes:
        bn = n.extra.get("busname")
        if bn:
            by_busname[bn] = n
        for a in n.extra.get("alias", []):
            alias_to_canonical[a] = n.key

    for n in nodes:
        if n.kind is NodeKind.DBUS and _is_placeholder(n.exec_path):
            target = by_busname.get(n.key)
            if target is not None and target.exec_binary_id is not None:
                n.exec_raw = target.exec_raw
                n.exec_path = target.exec_path
                n.exec_binary_id = target.exec_binary_id
                n.run_as.user = n.run_as.user or target.run_as.user
                n.run_as.caps = n.run_as.caps or target.run_as.caps
                n.run_as.selinux = n.run_as.selinux or target.run_as.selinux
                n.extra["exec_inherited_from"] = target.key

    for e in edges:
        if e.dst_key in alias_to_canonical:
            e.dst_key = alias_to_canonical[e.dst_key]


def build_activation(conn, firmware_id: int, rootfs: Path) -> list[CoverageEntry]:
    resolver = ExecResolver(store.load_binary_path_index(conn, firmware_id))
    ctx = ProviderContext(rootfs=Path(rootfs).resolve(), resolver=resolver)

    store.clear_activation(conn, firmware_id)

    coverage: list[CoverageEntry] = []
    nodes = []
    edges = []

    # ---- structured phase ----
    for prov in providers_for_phase("structured"):
        conf = prov.detect(ctx)
        if conf <= 0:
            coverage.append(CoverageEntry(prov.name, False, 0.0, 0, 0, 0))
            continue
        result = prov.parse(ctx)
        nodes += result.nodes
        edges += result.edges
        coverage.append(
            CoverageEntry(prov.name, True, conf, len(result.nodes),
                          len(result.edges), result.files_parsed, result.notes)
        )

    # cross-provider linking (dbus exec inheritance via systemd BusName, alias rewrite)
    _postprocess(nodes, edges)

    # ---- residual phase (only touches binaries no structured provider explained) ----
    ctx.claimed_binary_ids = {n.exec_binary_id for n in nodes if n.exec_binary_id is not None}
    for prov in providers_for_phase("residual"):
        conf = prov.detect(ctx)
        result = prov.parse(ctx)
        nodes += result.nodes
        edges += result.edges
        coverage.append(
            CoverageEntry(prov.name, conf > 0, conf, len(result.nodes),
                          len(result.edges), result.files_parsed, result.notes)
        )

    store.persist(conn, firmware_id, nodes, edges)
    conn.commit()
    return coverage

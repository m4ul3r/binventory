"""D-Bus activation overlay — cross-cutting, sits on top of whatever init is present.

Maps each ``org.*.service`` activation file to its Exec / SystemdService and run-as,
with trigger=dbus (IPC-reachable). Emits an ``activates`` edge to the backing
systemd unit when ``SystemdService=`` is present, using the shared unit-name key so
the edge lands on the systemd provider's node.
"""

from __future__ import annotations

from ..model import (
    ActivationEdge,
    ActivationNode,
    NodeKind,
    ProviderResult,
    Relation,
    RunAs,
    Trigger,
)
from ..provider import ProviderContext, register
from ..unitfile import first, parse_unit

_SVC_DIRS = [
    "usr/share/dbus-1/system-services",
    "share/dbus-1/system-services",
]
# D-Bus .service files use the section header "[D-BUS Service]".
_SECTIONS = ("D-BUS Service", "D-BUS Service ")


class DbusProvider:
    name = "dbus"
    phase = "structured"

    def detect(self, ctx: ProviderContext) -> float:
        return 1.0 if any((ctx.rootfs / d).is_dir() for d in _SVC_DIRS) else 0.0

    def parse(self, ctx: ProviderContext) -> ProviderResult:
        res = ProviderResult()
        r = ctx.rootfs
        for d in _SVC_DIRS:
            base = r / d
            if not base.is_dir():
                continue
            for f in sorted(base.glob("*.service")):
                res.files_parsed += 1
                data = parse_unit(f)
                sect = {}
                for s in _SECTIONS:
                    if s in data:
                        sect = data[s]
                        break
                name = first(sect, "Name")
                if not name:
                    continue
                node = ActivationNode(
                    key=name,
                    kind=NodeKind.DBUS,
                    provider=self.name,
                    name=name,
                    source_file=str(f.relative_to(r)),
                    trigger=Trigger.DBUS,
                    run_as=RunAs(user=first(sect, "User")),
                )
                exec_raw = first(sect, "Exec")
                if exec_raw:
                    node.exec_raw = exec_raw
                    node.exec_path, node.exec_binary_id = ctx.resolver.resolve(exec_raw)
                res.nodes.append(node)

                systemd_svc = first(sect, "SystemdService")
                if systemd_svc:
                    res.edges.append(
                        ActivationEdge(name, systemd_svc, Relation.ACTIVATES, Trigger.DBUS, provider=self.name)
                    )
        res.notes.append(f"{len(res.nodes)} dbus-activatable names")
        # TODO: parse etc/dbus-1/system.d/*.conf policy (<allow send_destination=...>)
        #       to add caller-reachability (who can reach each interface). That turns
        #       "dbus-activatable" into "dbus-activatable BY <these uids/contexts>".
        return res


register(DbusProvider())

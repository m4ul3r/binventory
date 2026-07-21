"""systemd activation provider — reusable across every systemd-based image.

Covers: ExecStart -> binary, User/caps/SELinux run-as, .wants/.requires enablement,
[Unit] ordering/dependency edges, [Install] WantedBy/RequiredBy, .socket -> service
and .timer -> service activation. Good enough to re-rank the surface; finer trigger
logic (Type=notify vs dbus, template units, drop-ins) is left as TODO.
"""

from __future__ import annotations

from pathlib import Path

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

_UNIT_DIRS = ["lib/systemd/system", "usr/lib/systemd/system", "etc/systemd/system"]
_UNIT_SUFFIXES = (".service", ".socket", ".target", ".timer", ".mount", ".path")
_BOOT_TARGETS = {
    "default.target", "multi-user.target", "graphical.target",
    "basic.target", "sysinit.target",
}


class SystemdProvider:
    name = "systemd"
    phase = "structured"

    def detect(self, ctx: ProviderContext) -> float:
        r = ctx.rootfs
        if (r / "lib/systemd/systemd").exists() or (r / "usr/lib/systemd/systemd").exists():
            return 1.0
        if any((r / d).is_dir() for d in _UNIT_DIRS):
            return 0.8
        return 0.0

    def parse(self, ctx: ProviderContext) -> ProviderResult:
        res = ProviderResult()
        r = ctx.rootfs

        # earliest unit dir wins on name collision (lib/ is the vendor default)
        unit_files: dict[str, Path] = {}
        for d in _UNIT_DIRS:
            base = r / d
            if not base.is_dir():
                continue
            for f in sorted(base.iterdir()):
                if f.is_file() and f.name.endswith(_UNIT_SUFFIXES):
                    if f.name not in unit_files:
                        unit_files[f.name] = f
                    res.files_parsed += 1

        enabled = self._enabled_units(r)

        for uname, fpath in unit_files.items():
            kind = self._kind(uname)
            data = parse_unit(fpath)
            unit = data.get("Unit", {})
            install = data.get("Install", {})
            node = ActivationNode(
                key=uname,
                kind=kind,
                provider=self.name,
                name=uname,
                source_file=str(fpath.relative_to(r)),
                enabled=uname in enabled,
            )

            if kind is NodeKind.SERVICE:
                svc = data.get("Service", {})
                exec_raw = first(svc, "ExecStart")
                if exec_raw:
                    node.exec_raw = exec_raw
                    node.exec_path, node.exec_binary_id = ctx.resolver.resolve(exec_raw)
                node.run_as = RunAs(
                    user=first(svc, "User"),
                    caps=first(svc, "CapabilityBoundingSet") or first(svc, "AmbientCapabilities"),
                    selinux=first(svc, "SELinuxContext"),
                )
                node.trigger = self._service_trigger(svc, uname, enabled)
                busname = first(svc, "BusName")
                if busname:
                    # lets the dbus provider inherit this service's real exec
                    node.extra["busname"] = busname
            elif kind is NodeKind.SOCKET:
                sock = data.get("Socket", {})
                listen: list[str] = []
                for k in ("ListenStream", "ListenDatagram", "ListenSequentialPacket", "ListenFIFO"):
                    listen += sock.get(k, [])
                node.trigger = Trigger.SOCKET
                node.extra["listen"] = listen
                target_svc = first(sock, "Service") or (uname[:-7] + ".service")  # strip ".socket"
                res.edges.append(
                    ActivationEdge(uname, target_svc, Relation.ACTIVATES, Trigger.SOCKET, provider=self.name)
                )
            elif kind is NodeKind.TIMER:
                node.trigger = Trigger.TIMER
                target_svc = uname[:-6] + ".service"  # strip ".timer"
                res.edges.append(
                    ActivationEdge(uname, target_svc, Relation.ACTIVATES, Trigger.TIMER, provider=self.name)
                )
            elif kind is NodeKind.TARGET and uname in _BOOT_TARGETS:
                node.trigger = Trigger.BOOT

            res.nodes.append(node)

            # [Unit] ordering / dependency edges
            for ukey, rel in (
                ("Wants", Relation.WANTS),
                ("Requires", Relation.REQUIRES),
                ("Requisite", Relation.REQUIRES),
                ("BindsTo", Relation.REQUIRES),
                ("After", Relation.AFTER),
                ("Before", Relation.BEFORE),
            ):
                for spec in unit.get(ukey, []):
                    for tgt in spec.split():
                        res.edges.append(ActivationEdge(uname, tgt, rel, provider=self.name))

            # [Install] WantedBy/RequiredBy => the target activates this unit
            for ikey in ("WantedBy", "RequiredBy"):
                for spec in install.get(ikey, []):
                    for tgt in spec.split():
                        trig = Trigger.BOOT if tgt in _BOOT_TARGETS else Trigger.DEPENDENCY
                        res.edges.append(
                            ActivationEdge(tgt, uname, Relation.ACTIVATES, trig, provider=self.name)
                        )

            # [Install] Alias= lets other units (and dbus SystemdService=) reference
            # this unit by an alternate name; record so edges can be canonicalized.
            aliases: list[str] = []
            for spec in install.get("Alias", []):
                aliases += spec.split()
            if aliases:
                node.extra["alias"] = aliases

        res.notes.append(f"{len(unit_files)} unit files, {len(enabled)} enabled via *.wants/*.requires")
        return res

    @staticmethod
    def _kind(uname: str) -> NodeKind:
        if uname.endswith(".socket"):
            return NodeKind.SOCKET
        if uname.endswith(".target"):
            return NodeKind.TARGET
        if uname.endswith(".timer"):
            return NodeKind.TIMER
        return NodeKind.SERVICE

    @staticmethod
    def _service_trigger(svc, uname, enabled) -> Trigger:
        if (first(svc, "Type") or "").lower() == "dbus":
            return Trigger.DBUS
        if uname in enabled:
            return Trigger.BOOT
        # A socket-activated service is reached via its .socket node's edge; on its
        # own it is only a dependency until reachability propagates the trigger.
        return Trigger.DEPENDENCY

    @staticmethod
    def _enabled_units(r: Path) -> set[str]:
        enabled: set[str] = set()
        for d in _UNIT_DIRS:
            base = r / d
            if not base.is_dir():
                continue
            for link in base.glob("*.wants/*"):
                enabled.add(link.name)
            for link in base.glob("*.requires/*"):
                enabled.add(link.name)
        return enabled


register(SystemdProvider())

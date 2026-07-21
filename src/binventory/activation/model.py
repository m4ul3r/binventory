"""Normalized activation model — firmware-agnostic.

Every provider (systemd, sysv, procd, dbus, vendor manifest, ...) populates THESE
types. Downstream queries never learn which mechanism produced a node.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class NodeKind(str, Enum):
    SERVICE = "service"          # a launchable process unit
    SOCKET = "socket"            # a socket-activation endpoint
    DBUS = "dbus"                # a dbus-activatable name
    TARGET = "target"            # a grouping / sync point (target, runlevel)
    DEVICE = "device"            # udev/mdev-triggered
    TIMER = "timer"              # time-triggered (timer/cron)
    LAUNCH_ENTRY = "launch_entry"  # vendor manifest entry (app launcher / lifecycle manager)


class Trigger(str, Enum):
    BOOT = "boot"                # started as part of the boot target graph
    SOCKET = "socket"            # activated on socket connection (often pre-auth/remote)
    DBUS = "dbus"                # activated on dbus name request (IPC-reachable)
    DEVICE = "device"            # activated by a device event (udev/mdev)
    TIMER = "timer"              # activated by a timer/cron
    DEPENDENCY = "dependency"    # pulled in only as a dependency of another unit
    MANUAL = "manual"            # present but not auto-activated
    VENDOR_STATE = "vendor_state"  # activated by a vendor lifecycle/launcher state
    UNKNOWN = "unknown"


# Triggers that are "roots" of reachability: if a node carries one of these it is
# reachable without any other node having to activate it.
ROOT_TRIGGERS = (
    Trigger.BOOT.value,
    Trigger.SOCKET.value,
    Trigger.DBUS.value,
    Trigger.DEVICE.value,
    Trigger.TIMER.value,
)


class Relation(str, Enum):
    ACTIVATES = "activates"      # src causes dst to start (socket->service, target->wants)
    WANTS = "wants"
    REQUIRES = "requires"
    AFTER = "after"
    BEFORE = "before"
    REFERENCES = "references"    # low-confidence: src text mentions dst's binary (fallback)


@dataclass
class RunAs:
    user: Optional[str] = None       # name as written; resolve to uid later
    uid: Optional[int] = None
    gid: Optional[int] = None
    caps: Optional[str] = None       # CapabilityBoundingSet / AmbientCapabilities
    selinux: Optional[str] = None    # SELinuxContext / seclabel
    cgroup: Optional[str] = None


@dataclass
class ActivationNode:
    # ``key`` is the provider-stable, cross-provider-shareable name. Edges reference
    # nodes by key, so a dbus provider can point an edge at a systemd ".service"
    # node simply by using the same name.
    key: str
    kind: NodeKind
    provider: str
    name: Optional[str] = None
    source_file: Optional[str] = None    # rootfs-relative file this came from
    exec_raw: Optional[str] = None       # raw ExecStart / command string
    exec_path: Optional[str] = None      # argv[0], rootfs-relative (pre-resolution)
    exec_binary_id: Optional[int] = None  # resolved -> binary.id
    trigger: Trigger = Trigger.UNKNOWN
    enabled: Optional[bool] = None
    confidence: float = 1.0
    run_as: RunAs = field(default_factory=RunAs)
    extra: dict = field(default_factory=dict)  # provider-specific, JSON-serialized


@dataclass
class ActivationEdge:
    src_key: str
    dst_key: Optional[str]               # may reference another provider's node key
    relation: Relation
    trigger: Trigger = Trigger.UNKNOWN
    confidence: float = 1.0
    provider: str = ""


@dataclass
class ProviderResult:
    nodes: list[ActivationNode] = field(default_factory=list)
    edges: list[ActivationEdge] = field(default_factory=list)
    files_parsed: int = 0
    notes: list[str] = field(default_factory=list)


@dataclass
class CoverageEntry:
    provider: str
    detected: bool
    confidence: float
    nodes: int
    edges: int
    files_parsed: int
    notes: list[str] = field(default_factory=list)

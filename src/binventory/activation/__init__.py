"""Activation / reachability tier (Phase 1.5) — SKETCH/SCAFFOLD.

A third graph, orthogonal to the DT_NEEDED dependency graph: *what actually runs,
as whom, triggered by what*. The dependency graph answers "what links to what";
this answers "what is reachable, privileged, and exposed" — the dominant VR
prioritization signal.

Design:
- ``model``        — the normalized, firmware-agnostic schema (nodes/edges/run-as).
- ``provider``     — the per-MECHANISM plugin protocol + registry. Providers are
                     keyed to a mechanism (systemd, dbus, sysv, procd, ...), NOT to
                     a firmware, so one provider is reused across every image using
                     that mechanism.
- ``resolver``     — shared exec-string -> binary.id resolution (generalizes the
                     ld.so.conf resolution linker.py already does).
- ``orchestrator`` — runs all detected providers, builds the graph, emits a
                     coverage report (incl. orphan executables).
- ``store``        — persistence + reachability/orphan queries.

The model and the queries are universal; only parsers are pluggable; and
"no parser yet" degrades to a heuristic reference edge + an honest coverage
number, never to silence.
"""

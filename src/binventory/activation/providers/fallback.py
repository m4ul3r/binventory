"""String-reference fallback (residual phase) — mechanism-agnostic safety net.

For every executable NO structured provider claimed, scan shell scripts / configs /
manifests for a reference to the binary near an exec/launch token, and emit a
LOW-CONFIDENCE ``references`` edge. Catches rc.local, vendor launchers, and manifests
whose format has not been reversed yet (e.g. a proprietary app-launcher manifest).
Confidence-tagged (0.3) so it never masquerades as a parsed unit.

NOTE (perf): this is the naive O(files x basenames x lines) version. For a 40k-file
rootfs replace the inner match with a single Aho-Corasick / compiled-alternation pass
over all unclaimed basenames. Kept simple here to make the shape obvious.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..model import ActivationEdge, ActivationNode, NodeKind, ProviderResult, Relation, Trigger
from ..provider import ProviderContext, register

_SCAN_SUFFIXES = (".sh", ".cfg", ".conf", ".xml", ".rc", ".env", ".target", ".service")
_EXEC_TOKENS = ("exec", "start", "launch", "spawn", "run", "daemon", "&", "/bin/")
_SKIP_TOP = {"proc", "sys", "dev", "bndbs", "lost+found"}
_MAX_BYTES = 512 * 1024


class FallbackProvider:
    name = "reference-scan"
    phase = "residual"

    def detect(self, ctx: ProviderContext) -> float:
        return 0.3  # always weakly applicable

    def parse(self, ctx: ProviderContext) -> ProviderResult:
        res = ProviderResult()
        r = ctx.rootfs

        # only the binaries no structured provider explained
        unclaimed = {
            path: bid
            for path, bid in ctx.resolver.known_paths().items()
            if bid not in ctx.claimed_binary_ids
        }
        if not unclaimed:
            res.notes.append("every executable already has a structured launch path")
            return res

        # basename -> (path, binary_id); drop ambiguous basenames to avoid false hits
        by_base: dict[str, tuple[str, int]] = {}
        ambiguous: set[str] = set()
        for path, bid in unclaimed.items():
            base = path.rsplit("/", 1)[-1]
            if base in by_base and by_base[base][1] != bid:
                ambiguous.add(base)
            else:
                by_base[base] = (path, bid)
        for base in ambiguous:
            by_base.pop(base, None)

        emitted: dict[str, ActivationNode] = {}
        for dirpath, dirnames, filenames in os.walk(r):
            rel = os.path.relpath(dirpath, r)
            top = rel.split(os.sep)[0] if rel != "." else ""
            if top in _SKIP_TOP:
                dirnames[:] = []
                continue
            for fn in filenames:
                if not fn.endswith(_SCAN_SUFFIXES):
                    continue
                fpath = Path(dirpath) / fn
                try:
                    if fpath.stat().st_size > _MAX_BYTES:
                        continue
                    text = fpath.read_text(errors="replace")
                except OSError:
                    continue
                res.files_parsed += 1
                src_key = "ref:" + str(fpath.relative_to(r))
                for line in text.splitlines():
                    low = line.lower()
                    if not any(tok in low for tok in _EXEC_TOKENS):
                        continue
                    for base, (path, bid) in by_base.items():
                        if base in line:
                            dst_key = "bin:" + path
                            if dst_key not in emitted:
                                emitted[dst_key] = ActivationNode(
                                    key=dst_key,
                                    kind=NodeKind.LAUNCH_ENTRY,
                                    provider=self.name,
                                    name=base,
                                    exec_path=path,
                                    exec_binary_id=bid,
                                    trigger=Trigger.UNKNOWN,
                                    confidence=0.3,
                                )
                                res.nodes.append(emitted[dst_key])
                            res.edges.append(
                                ActivationEdge(
                                    src_key, dst_key, Relation.REFERENCES,
                                    Trigger.UNKNOWN, confidence=0.3, provider=self.name,
                                )
                            )

        res.notes.append(
            f"{len(emitted)}/{len(unclaimed)} unclaimed binaries got a low-confidence reference edge"
        )
        return res


register(FallbackProvider())

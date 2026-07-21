"""Importing this package registers every available provider.

Providers self-register at import time via ``register(...)``. We auto-discover all
sibling modules so that engagement/vendor-specific providers can be dropped in (or
git-ignored) without editing this file — a fresh checkout simply has fewer providers.
"""

import importlib
import pkgutil

for _mod in pkgutil.iter_modules(__path__):
    if not _mod.name.startswith("_"):
        importlib.import_module(f"{__name__}.{_mod.name}")

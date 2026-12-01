"""Bounded Windows retry for publishing a new directory without overwriting it."""
from __future__ import annotations

import os
from pathlib import Path
import time


def _is_windows() -> bool:
    return os.name == "nt"


def publish_new_directory(source: Path, target: Path) -> None:
    """Rename a prepared directory; retry only transient Windows sharing failures.

    Existing targets are never replaced. All other errors propagate unchanged.
    """
    source, target = Path(source), Path(target)
    for attempt in range(5):
        if target.exists():
            raise FileExistsError(f"output already exists: {target}")
        try:
            os.rename(source, target)
            return
        except PermissionError as exc:
            if not _is_windows() or getattr(exc, "winerror", None) not in (5, 32):
                raise
            if target.exists() or attempt == 4:
                raise
            time.sleep(0.05 * (attempt + 1))

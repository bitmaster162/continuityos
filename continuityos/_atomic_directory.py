"""Bounded Windows retry for publishing a new directory without overwriting it."""
from __future__ import annotations

import os
import ctypes
import errno
import sys
from pathlib import Path
import time


def _is_windows() -> bool:
    return os.name == "nt"


def _rename_no_replace(source: Path, target: Path) -> None:
    if _is_windows():
        os.rename(source, target)
        return
    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform.startswith("linux"):
        rename = getattr(libc, "renameat2", None)
        args = (-100, os.fsencode(source), -100, os.fsencode(target), 1)
        types = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    elif sys.platform == "darwin":
        rename = getattr(libc, "renamex_np", None)
        args = (os.fsencode(source), os.fsencode(target), 4)
        types = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
    else:
        rename = None
    if rename is None:
        raise OSError(errno.ENOTSUP, "atomic no-replace directory rename unavailable")
    rename.argtypes = types
    rename.restype = ctypes.c_int
    if rename(*args) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), str(target))


def publish_new_directory(source: Path, target: Path) -> None:
    """Rename a prepared directory; retry only transient Windows sharing failures.

    Existing targets are never replaced. All other errors propagate unchanged.
    Requires native no-replace rename support: Windows, Linux renameat2,
    or macOS renamex_np on a supporting filesystem. Unsupported platforms,
    libc versions, filesystems or sandbox policies fail closed; no unsafe
    check-then-rename fallback is used.
    """
    source, target = Path(source), Path(target)
    for attempt in range(5):
        if os.path.lexists(target):
            raise FileExistsError(f"output already exists: {target}")
        try:
            _rename_no_replace(source, target)
            return
        except PermissionError as exc:
            if not _is_windows() or getattr(exc, "winerror", None) not in (5, 32):
                raise
            if os.path.lexists(target) or attempt == 4:
                raise
            time.sleep(0.05 * (attempt + 1))

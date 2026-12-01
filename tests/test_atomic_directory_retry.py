from __future__ import annotations

import errno
from pathlib import Path
from unittest.mock import patch

import pytest

from continuityos._atomic_directory import publish_new_directory


def _windows_permission_error(code: int) -> PermissionError:
    error = PermissionError(errno.EACCES, "sharing violation")
    error.winerror = code
    return error


def test_publish_new_directory_retries_transient_windows_error(tmp_path: Path) -> None:
    source = tmp_path / "prepared"
    target = tmp_path / "published"
    source.mkdir()
    (source / "receipt").write_text("untouched", encoding="utf-8")
    real_rename = __import__("os").rename
    calls = []

    def flaky_rename(a, b):
        calls.append(1)
        if len(calls) < 3:
            raise _windows_permission_error(5)
        return real_rename(a, b)

    with patch("continuityos._atomic_directory._is_windows", return_value=True), patch(
        "continuityos._atomic_directory.os.rename", side_effect=flaky_rename
    ), patch("continuityos._atomic_directory.time.sleep") as sleep:
        publish_new_directory(source, target)

    assert len(calls) == 3
    assert sleep.call_count == 2
    assert not source.exists()
    assert (target / "receipt").read_text(encoding="utf-8") == "untouched"


def test_publish_new_directory_never_overwrites_existing_target(tmp_path: Path) -> None:
    source, target = tmp_path / "prepared", tmp_path / "published"
    source.mkdir()
    target.mkdir()
    with pytest.raises(FileExistsError):
        publish_new_directory(source, target)
    assert source.is_dir() and target.is_dir()


def test_publish_new_directory_does_not_retry_unrelated_errors(tmp_path: Path) -> None:
    source, target = tmp_path / "prepared", tmp_path / "published"
    source.mkdir()
    with patch("continuityos._atomic_directory._is_windows", return_value=True), patch(
        "continuityos._atomic_directory.os.rename",
        side_effect=_windows_permission_error(87),
    ) as rename:
        with pytest.raises(PermissionError):
            publish_new_directory(source, target)
    rename.assert_called_once()


def test_publish_new_directory_bounds_retries(tmp_path: Path) -> None:
    source, target = tmp_path / "prepared", tmp_path / "published"
    source.mkdir()
    with patch("continuityos._atomic_directory._is_windows", return_value=True), patch(
        "continuityos._atomic_directory.os.rename",
        side_effect=_windows_permission_error(32),
    ) as rename, patch("continuityos._atomic_directory.time.sleep") as sleep:
        with pytest.raises(PermissionError):
            publish_new_directory(source, target)
    assert rename.call_count == 5
    assert sleep.call_count == 4
    assert source.is_dir() and not target.exists()

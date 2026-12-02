"""C16 hosted-lab pair preparation and offline control receipt CLI.

Only fixed lab filenames are accepted. This module never executes an image.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import stat

from continuityos.h3.c16_provenance import MAX_MAP_BYTES, bind_map, check_controls, digest
from continuityos.h3.matched_pe_entry import MAX_IMAGE_BYTES, make_companion, require, PeContractError


def read_bounded(path: Path, limit: int) -> bytes:
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not (getattr(info, "st_file_attributes", 0) & 0x400), "NOT_ORDINARY_FILE")
    require(0 < info.st_size <= limit, "FILE_SIZE")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == info.st_size, "FILE_CHANGED_OR_OVERSIZE")
    return raw


def prepare(root: Path, *, source: str, image_hash: str, map_hash: str) -> dict:
    normal_path = root / "h3_task_lifecycle.exe"
    map_path = root / "h3_task_lifecycle.map"
    custom_path = root / "h3_task_lifecycle_precrt.exe"
    normal = read_bounded(normal_path, MAX_IMAGE_BYTES)
    map_raw = read_bounded(map_path, MAX_MAP_BYTES)
    binding = bind_map(normal, map_raw, expected_image=image_hash, expected_map=map_hash, source_sha=source)
    custom, pair = make_companion(normal, normal_rva=binding["normal_rva"], custom_rva=binding["custom_rva"])
    with custom_path.open("xb") as stream:
        stream.write(custom)
    require(read_bounded(custom_path, MAX_IMAGE_BYTES) == custom, "COMPANION_READBACK")
    require(read_bounded(normal_path, MAX_IMAGE_BYTES) == normal, "NORMAL_CHANGED")
    require(read_bounded(map_path, MAX_MAP_BYTES) == map_raw, "MAP_CHANGED")
    return {
        "schema": "continuityos.h3.c16-build-pair/v1",
        "status": "PAIR_PREPARED",
        "source_sha": source,
        "binding": binding,
        "pair": pair,
        "root_cause": "UNKNOWN",
        "runtime_admission": "HOLD",
        "production_can_execute": False,
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_JSON_KEY")
        result[key] = value
    return result


def validate_control_file(path: Path, *, source: str, run_id: str, normal_hash: str, custom_hash: str) -> dict:
    raw = read_bounded(path, 32768)
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=lambda _: require(False, "JSON_CONSTANT"))
    return check_controls(rows, source_sha=source, run_id=run_id, attempt=1,
                          normal_sha=normal_hash, custom_sha=custom_hash)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    pair = sub.add_parser("prepare")
    pair.add_argument("--build-root", type=Path, required=True)
    pair.add_argument("--source", required=True)
    pair.add_argument("--image-hash", required=True)
    pair.add_argument("--map-hash", required=True)
    control = sub.add_parser("controls")
    control.add_argument("--receipt", type=Path, required=True)
    control.add_argument("--source", required=True)
    control.add_argument("--run-id", required=True)
    control.add_argument("--normal-hash", required=True)
    control.add_argument("--custom-hash", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "prepare":
            result = prepare(args.build_root, source=args.source, image_hash=args.image_hash, map_hash=args.map_hash)
        else:
            result = validate_control_file(args.receipt, source=args.source, run_id=args.run_id,
                                           normal_hash=args.normal_hash, custom_hash=args.custom_hash)
    except (PeContractError, OSError, ValueError, TypeError) as exc:
        print(json.dumps({"status": "INVALID", "error": str(exc) if isinstance(exc, PeContractError) else type(exc).__name__,
                          "runtime_admission": "HOLD", "production_can_execute": False}))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

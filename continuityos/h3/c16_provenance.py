"""Offline C16 linker-map and control receipt checks, not execution authority."""
from __future__ import annotations

import hashlib
import re
import struct

from continuityos.h3.matched_pe_entry import inspect, require

MAX_MAP_BYTES = 2 * 1024 * 1024
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
BASE = re.compile(r"^\s*Preferred load address is ([0-9A-Fa-f]{16})\s*$")
ENTRY = re.compile(r"^\s*entry point at\s+([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s*$")
SYMBOL = re.compile(
    r"^\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+"
    r"h3_precrt_entry\s+([0-9A-Fa-f]{16})\s+f\s+h3_task_lifecycle\.obj\s*$"
)


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def hex_value(value, pattern) -> bool:
    return type(value) is str and pattern.fullmatch(value) is not None


def bind_map(image: bytes, map_bytes: bytes, *, expected_image: str,
             expected_map: str, source_sha: str) -> dict:
    """Check supplied bytes against externally supplied hashes and MSVC map coordinates.

    Does not authenticate the origin of expected hashes or prove symbol semantics.
    Unsupported map syntax is deliberately rejected.
    """
    layout = inspect(image)
    require(hex_value(source_sha, HEX40), "SOURCE_SHA")
    require(hex_value(expected_image, HEX64) and digest(image) == expected_image, "IMAGE_HASH")
    require(type(map_bytes) is bytes and 0 < len(map_bytes) <= MAX_MAP_BYTES, "MAP_SIZE")
    require(hex_value(expected_map, HEX64) and digest(map_bytes) == expected_map, "MAP_HASH")
    require(all(b in (9, 10, 13) or 32 <= b < 127 for b in map_bytes), "MAP_ENCODING")
    lines = map_bytes.decode("ascii").splitlines()
    require(all(len(line) <= 4096 for line in lines), "MAP_LINE_LIMIT")
    bases = [m for line in lines if (m := BASE.fullmatch(line))]
    entries = [m for line in lines if (m := ENTRY.fullmatch(line))]
    # Count bare symbol tokens, including malformed rows; MSVC also emits
    # distinct metadata names such as $unwind$h3_precrt_entry.
    mentions = [line for line in lines if re.search(r"(?<!\S)h3_precrt_entry(?!\S)", line)]
    require(len(bases) == len(entries) == len(mentions) == 1, "MAP_AMBIGUOUS")
    require(sum("preferred load address" in line.lower() for line in lines) == 1, "MAP_BASE_AMBIGUOUS")
    require(sum("entry point at" in line.lower() for line in lines) == 1, "MAP_ENTRY_AMBIGUOUS")
    symbol = SYMBOL.fullmatch(mentions[0])
    require(symbol is not None, "MAP_SYMBOL_FORMAT")
    pe_offset = struct.unpack_from("<I", image, 0x3C)[0]
    image_base = struct.unpack_from("<Q", image, pe_offset + 24 + 24)[0]
    require(image_base > 0 and int(bases[0][1], 16) == image_base, "MAP_IMAGE_BASE")

    def coordinate(match):
        index, offset = int(match[1], 16), int(match[2], 16)
        require(1 <= index <= len(layout.sections), "MAP_SECTION_INDEX")
        section = layout.sections[index - 1]
        require(offset < min(section.virtual_size, section.raw_size), "MAP_SECTION_OFFSET")
        rva = section.rva + offset
        layout.require_code(rva)
        return rva

    normal_rva = coordinate(entries[0])
    custom_rva = coordinate(symbol)
    require(normal_rva == layout.entry_rva, "MAP_NORMAL_ENTRY")
    require(custom_rva != normal_rva, "MAP_SAME_ENTRY")
    require(image_base + custom_rva == int(symbol[3], 16), "MAP_SYMBOL_VA")
    return {
        "schema": "continuityos.h3.c16-map-binding/v1",
        "status": "MAP_COORDINATES_MATCH",
        "source_sha": source_sha,
        "image_sha256": expected_image,
        "map_sha256": expected_map,
        "normal_rva": normal_rva,
        "custom_rva": custom_rva,
        "symbol": "h3_precrt_entry",
        "symbol_object": "h3_task_lifecycle.obj",
        "origin_authenticity": "UNVERIFIED",
        "disassembly": "NOT_EVALUATED",
        "native_execution": "NOT_PERFORMED",
        "runtime_admission": "HOLD",
        "production_can_execute": False,
    }


CONTROL_FIELDS = frozenset({
    "role", "image_sha256", "source_sha", "run_id", "attempt", "pid",
    "creation_before", "creation_after", "original_handle", "exit_code",
    "wait_result", "termination_verified", "timed_out", "truncated",
    "streams_complete", "stdout_bytes", "stderr_bytes",
})


def check_controls(rows: list, *, source_sha: str, run_id: str, attempt: int,
                   normal_sha: str, custom_sha: str) -> dict:
    """Check a pair of declared ordinary-launch receipts; never launches a process."""
    require(hex_value(source_sha, HEX40), "SOURCE_SHA")
    require(type(run_id) is str and re.fullmatch(r"[1-9][0-9]{0,19}", run_id) is not None, "RUN_ID")
    require(type(attempt) is int and attempt == 1, "ATTEMPT")
    require(hex_value(normal_sha, HEX64) and hex_value(custom_sha, HEX64)
            and normal_sha != custom_sha, "CONTROL_IMAGES")
    require(type(rows) is list and len(rows) == 2, "CONTROL_COUNT")
    identities = set()
    for row, role, image, marker in zip(rows, ("normal", "custom"), (normal_sha, custom_sha), (0xC141, 0xC142)):
        require(type(row) is dict and row.keys() == CONTROL_FIELDS, "CONTROL_FIELDS")
        for key, expected in (("role", role), ("image_sha256", image), ("source_sha", source_sha),
                              ("run_id", run_id), ("attempt", attempt)):
            require(type(row[key]) is type(expected) and row[key] == expected, "CONTROL_CONTEXT")
        pid = row["pid"]
        creation = row["creation_before"]
        require(type(pid) is int and 0 < pid <= 0xFFFFFFFF, "CONTROL_PID")
        require(type(creation) is str and re.fullmatch(r"[0-9a-f]{16}", creation) is not None
                and creation != "0" * 16 and row["creation_after"] == creation, "CONTROL_CREATION")
        require((pid, creation) not in identities, "CONTROL_IDENTITY_REUSE")
        identities.add((pid, creation))
        for key, expected in (("original_handle", True), ("termination_verified", True),
                              ("timed_out", False), ("truncated", False), ("streams_complete", True)):
            require(row[key] is expected, "CONTROL_CAPTURE")
        for key, expected in (("exit_code", marker), ("wait_result", 0), ("stdout_bytes", 0), ("stderr_bytes", 0)):
            require(type(row[key]) is int and row[key] == expected, "CONTROL_MARKER_OR_OUTPUT")
    return {
        "schema": "continuityos.h3.c16-control-check/v1",
        "status": "DECLARED_CONTROL_RECEIPTS_MATCH",
        "source_sha": source_sha,
        "run_id": run_id,
        "attempt": attempt,
        "control_count": 2,
        "execution_provenance": "UNVERIFIED",
        "native_execution": "NOT_PERFORMED_BY_VALIDATOR",
        "runtime_admission": "HOLD",
        "production_can_execute": False,
    }

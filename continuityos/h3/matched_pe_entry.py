"""C16 offline PE-entry equivalence primitives; never launches an image.

An independently bound linker-symbol receipt is required by the caller.
This module proves a byte relation, not the meaning of either entrypoint.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct

MAX_IMAGE_BYTES = 16 * 1024 * 1024


class PeContractError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PeContractError(message)


def u16(raw: bytes, offset: int) -> int:
    require(0 <= offset <= len(raw) - 2, "U16_BOUNDS")
    return struct.unpack_from("<H", raw, offset)[0]


def u32(raw: bytes, offset: int) -> int:
    require(0 <= offset <= len(raw) - 4, "U32_BOUNDS")
    return struct.unpack_from("<I", raw, offset)[0]


@dataclass(frozen=True)
class Section:
    rva: int
    span: int
    virtual_size: int
    raw_offset: int
    raw_size: int
    flags: int


@dataclass(frozen=True)
class Layout:
    entry_offset: int
    entry_rva: int
    sections: tuple[Section, ...]

    def require_code(self, rva: int) -> None:
        require(type(rva) is int and 0 < rva <= 0xFFFFFFFF, "ENTRY_RVA")
        matches = [
            s for s in self.sections
            if s.rva <= rva < s.rva + min(s.raw_size, s.virtual_size)
        ]
        require(len(matches) == 1, "ENTRY_NOT_FILE_BACKED")
        s = matches[0]
        require(bool(s.flags & 0x20) and bool(s.flags & 0x20000000)
                and bool(s.flags & 0x40000000)
                and not (s.flags & 0x80000000), "ENTRY_NOT_RX_CODE")


def inspect(raw: bytes) -> Layout:
    require(type(raw) is bytes and 64 <= len(raw) <= MAX_IMAGE_BYTES, "IMAGE_SIZE_TYPE")
    require(raw[:2] == b"MZ", "DOS_MAGIC")
    pe = u32(raw, 0x3C)
    require(64 <= pe <= len(raw) - 24 and raw[pe:pe+4] == b"PE\0\0", "PE_SIGNATURE")
    coff = pe + 4
    require(u16(raw, coff) == 0x8664, "NOT_AMD64")
    count = u16(raw, coff + 2)
    require(1 <= count <= 96, "SECTION_COUNT")
    opt_size = u16(raw, coff + 16)
    characteristics = u16(raw, coff + 18)
    require(bool(characteristics & 2) and not (characteristics & 0x2000), "NOT_EXE")
    opt = coff + 20
    table = opt + opt_size
    require(opt_size == 240 and table + 40 * count <= len(raw), "OPTIONAL_HEADER_SIZE")
    require(u16(raw, opt) == 0x20B, "NOT_PE32_PLUS")
    require(u16(raw, opt + 68) == 3, "NOT_CONSOLE")
    require(u32(raw, opt + 64) == 0, "NONZERO_CHECKSUM")
    require(u32(raw, opt + 108) == 16, "DIRECTORY_COUNT")
    require(u32(raw, opt + 144) == 0 and u32(raw, opt + 148) == 0, "CERTIFICATE_TABLE")
    image_size = u32(raw, opt + 56)
    headers = u32(raw, opt + 60)
    require(table + count * 40 <= headers <= len(raw) and headers <= image_size, "HEADER_BOUNDS")
    sections = []
    for i in range(count):
        off = table + 40 * i
        virtual_size = u32(raw, off + 8)
        rva = u32(raw, off + 12)
        raw_size = u32(raw, off + 16)
        raw_offset = u32(raw, off + 20)
        flags = u32(raw, off + 36)
        span = max(virtual_size, raw_size)
        require(span > 0 and rva >= headers and rva + span <= image_size, "SECTION_VIRTUAL_BOUNDS")
        if raw_size:
            require(headers <= raw_offset and raw_offset + raw_size <= len(raw), "SECTION_RAW_BOUNDS")
        for old in sections:
            require(rva + span <= old.rva or old.rva + old.span <= rva, "SECTION_VIRTUAL_OVERLAP")
            if raw_size and old.raw_size:
                require(raw_offset + raw_size <= old.raw_offset
                        or old.raw_offset + old.raw_size <= raw_offset, "SECTION_RAW_OVERLAP")
        sections.append(Section(rva, span, virtual_size, raw_offset, raw_size, flags))
    layout = Layout(opt + 16, u32(raw, opt + 16), tuple(sections))
    layout.require_code(layout.entry_rva)
    return layout


def verify_pair(normal: bytes, custom: bytes, *, normal_rva: int, custom_rva: int) -> dict:
    a, b = inspect(normal), inspect(custom)
    require(a.entry_offset == b.entry_offset and len(normal) == len(custom), "LAYOUT_OR_LENGTH")
    require(type(normal_rva) is int and type(custom_rva) is int, "RVA_TYPE")
    require(a.entry_rva == normal_rva and b.entry_rva == custom_rva and normal_rva != custom_rva, "ENTRY_BINDING")
    off = a.entry_offset
    require(normal[:off] == custom[:off] and normal[off+4:] == custom[off+4:], "NON_ENTRY_BYTES_CHANGED")
    return {
        "schema": "continuityos.h3.c16-entry-pair/v1",
        "status": "ENTRY_FIELD_ONLY",
        "bytes": len(normal),
        "entry_field_offset": off,
        "normal_rva": normal_rva,
        "custom_rva": custom_rva,
        "normal_sha256": hashlib.sha256(normal).hexdigest(),
        "custom_sha256": hashlib.sha256(custom).hexdigest(),
        "normalized_sha256": hashlib.sha256(normal[:off] + b"\0" * 4 + normal[off+4:]).hexdigest(),
        "differing_bytes": sum(x != y for x, y in zip(normal[off:off+4], custom[off:off+4])),
        "symbol_provenance": "NOT_EVALUATED",
        "native_execution": "NOT_PERFORMED",
        "runtime_admission": "HOLD",
        "production_can_execute": False,
    }


def make_companion(normal: bytes, *, normal_rva: int, custom_rva: int) -> tuple[bytes, dict]:
    layout = inspect(normal)
    require(type(normal_rva) is int and layout.entry_rva == normal_rva, "NORMAL_ENTRY_BINDING")
    layout.require_code(custom_rva)
    require(normal_rva != custom_rva, "SAME_ENTRY")
    off = layout.entry_offset
    custom = normal[:off] + struct.pack("<I", custom_rva) + normal[off+4:]
    return custom, verify_pair(normal, custom, normal_rva=normal_rva, custom_rva=custom_rva)

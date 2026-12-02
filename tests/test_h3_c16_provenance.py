"""C16 synthetic MSVC-map and ordinary-control receipts, no Windows execution."""
import copy
import struct
import unittest

from continuityos.h3.c16_provenance import bind_map, check_controls, digest
from continuityos.h3.matched_pe_entry import PeContractError, make_companion


def put(raw, offset, value, fmt="<I"):
    struct.pack_into(fmt, raw, offset, value)


def fixture():
    raw = bytearray(0x600)
    raw[:2] = b"MZ"
    put(raw, 0x3C, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    put(raw, 0x84, 0x8664, "<H")
    put(raw, 0x86, 2, "<H")
    put(raw, 0x94, 240, "<H")
    put(raw, 0x96, 0x22, "<H")
    opt = 0x98
    put(raw, opt, 0x20B, "<H")
    put(raw, opt + 16, 0x1010)
    put(raw, opt + 56, 0x3000)
    put(raw, opt + 60, 0x200)
    put(raw, opt + 68, 3, "<H")
    put(raw, opt + 108, 16)
    for i, (rva, pointer, flags) in enumerate(((0x1000, 0x200, 0x60000020), (0x2000, 0x400, 0x40000040))):
        s = opt + 240 + i * 40
        for off, value in ((8, 0x180), (12, rva), (16, 0x200), (20, pointer), (36, flags)):
            put(raw, s + off, value)
    return bytes(raw)

SOURCE = "a" * 40
NORMAL = "b" * 64
CUSTOM = "c" * 64
MAP = b""" h3_task_lifecycle

 Preferred load address is 0000000140000000

 Address         Publics by Value              Rva+Base       Lib:Object

 0001:00000080 h3_precrt_entry 0000000140001080 f h3_task_lifecycle.obj

 entry point at 0001:00000010
"""


def image():
    raw = bytearray(fixture())
    struct.pack_into("<Q", raw, 0x98 + 24, 0x140000000)
    return bytes(raw)


def bind(raw=None, map_bytes=MAP, **overrides):
    raw = image() if raw is None else raw
    options = dict(expected_image=digest(raw), expected_map=digest(map_bytes), source_sha=SOURCE)
    options.update(overrides)
    return bind_map(raw, map_bytes, **options)


def rows():
    result = []
    for i, (role, sha, marker) in enumerate((("normal", NORMAL, 0xC141), ("custom", CUSTOM, 0xC142))):
        stamp = f"{i+1:016x}"
        result.append(dict(role=role, image_sha256=sha, source_sha=SOURCE, run_id="123", attempt=1,
                           pid=100+i, creation_before=stamp, creation_after=stamp, original_handle=True,
                           exit_code=marker, wait_result=0, termination_verified=True, timed_out=False,
                           truncated=False, streams_complete=True, stdout_bytes=0, stderr_bytes=0))
    return result


def controls(records, **overrides):
    options = dict(source_sha=SOURCE, run_id="123", attempt=1, normal_sha=NORMAL, custom_sha=CUSTOM)
    options.update(overrides)
    return check_controls(records, **options)


class MapTests(unittest.TestCase):
    def test_bound_coordinates(self):
        r = bind()
        self.assertEqual((r["normal_rva"], r["custom_rva"]), (0x1010, 0x1080))
        self.assertEqual(r["origin_authenticity"], "UNVERIFIED")
        self.assertEqual(r["disassembly"], "NOT_EVALUATED")
        self.assertFalse(r["production_can_execute"])
        _, pair = make_companion(image(), normal_rva=r["normal_rva"], custom_rva=r["custom_rva"])
        self.assertEqual(pair["normal_sha256"], r["image_sha256"])

    def test_msvc_unwind_metadata_is_not_second_entry_symbol(self):
        metadata = b" 0002:0000b860 $unwind$h3_precrt_entry 0000000140031860 h3_task_lifecycle.obj\n"
        result = bind(map_bytes=MAP + metadata)
        self.assertEqual(result["custom_rva"], 0x1080)
        with self.assertRaises(PeContractError):
            bind(map_bytes=MAP + metadata + b" h3_precrt_entry malformed\n")

    def test_bad_hash(self):
        for kw in (dict(expected_image="0"*64), dict(expected_map="0"*64), dict(source_sha="x"*40)):
            with self.subTest(kw=kw), self.assertRaises(PeContractError):
                bind(**kw)

    def test_bad_maps(self):
        cases = [
            MAP + MAP, MAP + b" h3_precrt_entry malformed\n",
            MAP.replace(b"h3_precrt_entry", b"other_symbol"),
            MAP.replace(b"h3_task_lifecycle.obj", b"other.obj"),
            MAP.replace(b" f ", b" i "),
            MAP.replace(b"0000000140000000", b"0000000150000000"),
            MAP.replace(b"0000000140001080", b"0000000140001081"),
            MAP.replace(b"0001:00000080", b"0002:00000080"),
            MAP.replace(b"0001:00000080", b"0000:00000080"),
            MAP.replace(b"0001:00000080", b"0001:00000180"),
            MAP.replace(b"0001:00000010", b"0001:00000011"),
            MAP.replace(b"0001:00000080", b"0001:00000010").replace(b"140001080", b"140001010"),
            MAP + b"\x00", MAP + b"x"*4097,
            MAP + b"Preferred load address is bad\n",
            MAP + b"entry point at malformed\n",
        ]
        for index, raw in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(PeContractError):
                bind(map_bytes=raw)


class ControlTests(unittest.TestCase):
    def test_pair(self):
        result = controls(rows())
        self.assertEqual(result["status"], "DECLARED_CONTROL_RECEIPTS_MATCH")
        self.assertEqual(result["execution_provenance"], "UNVERIFIED")
        self.assertFalse(result["production_can_execute"])

    def test_wrong_control(self):
        for key, value in (
            ("role", "custom"), ("image_sha256", CUSTOM), ("source_sha", "d"*40),
            ("run_id", "124"), ("attempt", True), ("pid", True), ("pid", 0),
            ("creation_after", "0"*16), ("original_handle", 1),
            ("exit_code", 0xC142), ("wait_result", False), ("termination_verified", False),
            ("timed_out", True), ("truncated", True), ("streams_complete", False),
            ("stdout_bytes", 1), ("stderr_bytes", False),
        ):
            r = rows()
            r[0][key] = value
            with self.subTest(key=key), self.assertRaises(PeContractError):
                controls(r)

    def test_closed_pair(self):
        r = rows()
        duplicate = copy.deepcopy(r)
        duplicate[1].update(pid=r[0]["pid"], creation_before=r[0]["creation_before"], creation_after=r[0]["creation_after"])
        extra = copy.deepcopy(r)
        extra[0]["authority"] = "PRODUCTION"
        missing = copy.deepcopy(r)
        del missing[1]["pid"]
        for invalid in ([], r[:1], r[::-1], duplicate, extra, missing):
            with self.subTest(invalid=invalid), self.assertRaises(PeContractError):
                controls(invalid)
        for kw in (dict(attempt=2), dict(run_id="0"), dict(normal_sha=CUSTOM)):
            with self.subTest(kw=kw), self.assertRaises(PeContractError):
                controls(r, **kw)

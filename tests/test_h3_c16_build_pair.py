"""Synthetic C16 build preparation, no real PE execution."""
import json
import struct
from pathlib import Path
import tempfile
import unittest

from continuityos.h3.c16_build_pair import prepare, validate_control_file
from continuityos.h3.c16_provenance import digest
from continuityos.h3.matched_pe_entry import PeContractError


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


def rows():
    result = []
    for i, (role, sha, marker) in enumerate((("normal", NORMAL, 0xC141), ("custom", CUSTOM, 0xC142))):
        stamp = f"{i+1:016x}"
        result.append(dict(role=role, image_sha256=sha, source_sha=SOURCE, run_id="123", attempt=1,
                           pid=100+i, creation_before=stamp, creation_after=stamp, original_handle=True,
                           exit_code=marker, wait_result=0, termination_verified=True, timed_out=False,
                           truncated=False, streams_complete=True, stdout_bytes=0, stderr_bytes=0))
    return result


class BuildPairTests(unittest.TestCase):
    def test_prepare_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            normal = root / "h3_task_lifecycle.exe"
            map_path = root / "h3_task_lifecycle.map"
            companion = root / "h3_task_lifecycle_precrt.exe"
            normal.write_bytes(image())
            map_path.write_bytes(MAP)
            options = dict(source=SOURCE, image_hash=digest(image()), map_hash=digest(MAP))
            receipt = prepare(root, **options)
            self.assertEqual(receipt["status"], "PAIR_PREPARED")
            self.assertEqual(normal.read_bytes(), image())
            self.assertEqual(receipt["pair"]["custom_sha256"], digest(companion.read_bytes()))
            before = companion.read_bytes()
            with self.assertRaises(FileExistsError):
                prepare(root, **options)
            self.assertEqual(companion.read_bytes(), before)

    def test_invalid_hash_creates_no_companion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "h3_task_lifecycle.exe").write_bytes(image())
            (root / "h3_task_lifecycle.map").write_bytes(MAP)
            with self.assertRaises(PeContractError):
                prepare(root, source=SOURCE, image_hash="0"*64, map_hash=digest(MAP))
            self.assertFalse((root / "h3_task_lifecycle_precrt.exe").exists())

    def test_control_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            file = Path(tmp) / "controls.json"
            options = dict(source=SOURCE, run_id="123", normal_hash=NORMAL, custom_hash=CUSTOM)
            file.write_text(json.dumps(rows()), encoding="utf-8")
            self.assertEqual(validate_control_file(file, **options)["control_count"], 2)
            file.write_text(json.dumps(rows()).replace('"role": "normal"', '"role": "normal", "role": "normal"'), encoding="utf-8")
            with self.assertRaises(PeContractError):
                validate_control_file(file, **options)

class SourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[1]
        script = root / "scripts/windows/Run-H3MatchedControlC16.ps1"
        workflow = root / ".github/workflows/h3-matched-control-c16.yml"
        if (not (root / ".git").exists() and not (root / "continuityos").exists()
                and not script.exists() and not workflow.exists()):
            raise unittest.SkipTest("source-only C16 runner contracts are not in the wheel suite")
        cls.script = script.read_text(encoding="utf-8")
        cls.workflow = workflow.read_text(encoding="utf-8")

    def test_single_link_and_exact_map(self):
        lines = [line for line in self.script.splitlines() if line.startswith("cl.exe ")]
        self.assertEqual(len(lines), 1)
        self.assertIn("/INCLUDE:h3_precrt_entry", lines[0])
        self.assertIn("/OPT:NOICF", lines[0])
        self.assertIn('/MAP:"$map"', lines[0])
        self.assertNotIn("/ENTRY:", lines[0])
        self.assertIn("continuityos.h3.c16_build_pair','prepare", self.script)
        self.assertIn("ENTRY_FIELD_ONLY", self.script)
        self.assertIn("@('/DISASM',$binary)", self.script)

    def test_control_order_identity_and_ceiling(self):
        start = self.script.index("# Refuse owner-machine execution")
        body = self.script[start:]
        self.assertLess(body.index("First attempt on a hosted"), body.index("New-Item"))
        self.assertLess(body.index("$pair=Build-C16"), body.index("Invoke-C16Control 'normal'"))
        self.assertLess(body.index("Invoke-C16Control 'normal'"), body.index("Invoke-C16Control 'custom'"))
        self.assertIn("original=p.SafeHandle;", self.script)
        self.assertIn("GetProcessTimes(original", self.script)
        self.assertIn("GetExitCodeProcess(original", self.script)
        self.assertNotIn("--precrt-lab", self.script)
        self.assertNotIn("CreateAppContainerProfile", self.script)
        self.assertIn("appcontainer='NOT_RUN'", self.script)
        self.assertIn("production_can_execute=$false", self.script)

    def test_workflow_isolated_and_read_only(self):
        self.assertIn("robert/h3-precrt-entry-probe-c15-20261129", self.workflow)
        self.assertIn("contents: read", self.workflow)
        self.assertIn("persist-credentials: false", self.workflow)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", self.workflow)
        self.assertIn("runs-on: windows-2022", self.workflow)
        self.assertIn("Run-H3MatchedControlC16.ps1", self.workflow)
        self.assertNotIn("workflow_dispatch:", self.workflow)
        self.assertNotIn("pull_request_target:", self.workflow)
        self.assertIn("appcontainer='NOT_RUN'", self.workflow)
        self.assertNotIn("h3_task_lifecycle.exe", self.workflow)

"""Synthetic C16 build preparation, no real PE execution."""
import json
from pathlib import Path
import tempfile
import unittest

from continuityos.h3.c16_build_pair import prepare, validate_control_file
from continuityos.h3.c16_provenance import digest
from continuityos.h3.matched_pe_entry import PeContractError
from test_h3_c16_provenance import SOURCE, NORMAL, CUSTOM, MAP, image, rows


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

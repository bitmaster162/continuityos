"""The compose file has to start the API the way the API accepts."""
from pathlib import Path
import re

import pytest

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.skipif(
    not (ROOT / "docker-compose.yml").exists(), reason="source-only files are not packaged in the wheel")


def test_compose_requires_a_token_and_stays_on_loopback():
    compose = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert re.search(r"CONTINUITYOS_TOKEN: \$\{CONTINUITYOS_TOKEN:\?[^}]+\}", compose)
    assert '"127.0.0.1:8077:8077"' in compose


def test_image_leaves_out_the_token_the_database_and_the_history():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert {"**/.env", "**/.env.*", "cos-data/", "**/*.db", ".git/"} <= set(ignored)

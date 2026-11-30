from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app

REPO_ROOT = Path(__file__).resolve().parent.parent
client = TestClient(app)


def test_health_endpoint():
    res = client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["service"] == "graveyard-shift"
    assert data["kiro_specs"] is True


def test_static_assets_and_spa_root():
    index = client.get("/")
    assert index.status_code == 200
    assert "text/html" in index.headers["content-type"]
    assert "Graveyard Shift" in index.text

    css = client.get("/static/styles.css")
    assert css.status_code == 200
    assert "--bg-canvas" in css.text

    js = client.get("/static/app.js")
    assert js.status_code == 200
    assert "renderGraveyardGraph" in js.text


def test_kiro_metadata_endpoint():
    res = client.get("/api/kiro/meta")
    assert res.status_code == 200
    meta = res.json()
    assert meta["present"] is True
    assert set(meta["specs"]) >= {"requirements.md", "design.md", "tasks.md"}
    assert set(meta["steering"]) >= {"product.md", "tech.md", "structure.md"}
    hook_files = {h["file"] for h in meta["hooks"]}
    assert hook_files >= {"on-save-audit.json", "pre-commit-resurrection-check.json"}


def test_list_and_get_samples():
    res = client.get("/api/samples")
    assert res.status_code == 200
    samples = res.json()
    ids = {s["id"] for s in samples}
    assert ids == {"billing-daemon-2019", "checkout-monolith-v1", "phantom-auth-service"}

    detail = client.get("/api/samples/billing-daemon-2019")
    assert detail.status_code == 200
    assert len(detail.json()["files"]) == 4

    missing = client.get("/api/samples/nonexistent-pack")
    assert missing.status_code == 404


@pytest.mark.parametrize(
    "sample_id,expected_min_score",
    [
        ("billing-daemon-2019", 70),
        ("checkout-monolith-v1", 70),
        ("phantom-auth-service", 60),
    ],
)
def test_analyze_all_sample_packs(sample_id: str, expected_min_score: int):
    res = client.post("/api/analyze", json={"sample_id": sample_id})
    assert res.status_code == 200
    report = res.json()
    assert report["haunt_score"] >= expected_min_score
    assert report["health_grade"] in ("D", "F")
    assert report["metrics"]["total_findings"] >= 6
    assert len(report["resurrection_plan"]) >= 4
    assert len(report["graph"]["nodes"]) >= 5
    assert len(report["graph"]["edges"]) >= 3
    assert len(report["post_mortem"]) == 5

    # Every resurrection step must include a real unified diff
    for step in report["resurrection_plan"]:
        assert "--- a/" in step["diff_preview"]
        assert "+++ b/" in step["diff_preview"]


def test_resurrect_apply_reduces_haunt_score():
    sample = client.get("/api/samples/billing-daemon-2019").json()
    res = client.post(
        "/api/resurrect/apply",
        json={
            "project_name": sample["name"],
            "files": sample["files"],
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["before_haunt_score"] >= 80
    assert data["after_haunt_score"] < data["before_haunt_score"]
    assert data["risk_reduced"] >= 50
    assert len(data["applied_step_ids"]) >= 5
    assert "yaml.safe_load(" in data["combined_patch"]
    assert "PyYAML==6.0.2" in data["combined_patch"]
    assert "FROM python:3.11-slim" in data["combined_patch"]


def test_resurrect_apply_empty_selection_is_noop():
    sample = client.get("/api/samples/phantom-auth-service").json()
    res = client.post(
        "/api/resurrect/apply",
        json={
            "project_name": sample["name"],
            "files": sample["files"],
            "step_ids": [],
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["applied_step_ids"] == []
    assert data["risk_reduced"] == 0
    assert data["before_haunt_score"] == data["after_haunt_score"]


def test_custom_python_malformed_syntax_does_not_crash():
    res = client.post(
        "/api/analyze",
        json={
            "project_name": "Broken Legacy Py2",
            "files": [{"path": "legacy.py", "content": "def broken(:\n    print 'py2'\n"}],
        },
    )
    assert res.status_code == 200
    report = res.json()
    assert any("Unparseable" in f["title"] for f in report["findings"])


def test_multipart_file_and_zip_upload():
    py_bytes = b"import os\nimport yaml\ndef dead_fn():\n    return yaml.load('a: 1')\n"
    res = client.post(
        "/api/analyze/upload",
        data={"project_name": "Direct Upload"},
        files={"files": ("service.py", py_bytes, "text/x-python")},
    )
    assert res.status_code == 200
    report = res.json()
    assert report["metrics"]["cve_count"] >= 1
    assert report["metrics"]["dead_code_count"] >= 1

    # ZIP archive upload
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("requirements.txt", "PyYAML==5.3\nrequests==2.22.0\n")
        zf.writestr("app.py", "import yaml\ndef main():\n    return yaml.load('x: 1')\n")
    buf.seek(0)
    zres = client.post(
        "/api/analyze/upload",
        data={"project_name": "Zip Service"},
        files={"files": ("legacy.zip", buf.getvalue(), "application/zip")},
    )
    assert zres.status_code == 200
    zreport = zres.json()
    assert zreport["metrics"]["files_scanned"] == 2
    assert zreport["metrics"]["cve_count"] >= 3


def test_upload_rejects_path_traversal_and_bad_extensions():
    bad_path = client.post(
        "/api/analyze",
        json={
            "project_name": "Bad",
            "files": [{"path": "../etc/passwd", "content": "root:x:0:0"}],
        },
    )
    assert bad_path.status_code == 400

    bad_ext = client.post(
        "/api/analyze/upload",
        files={"files": ("binary.exe", b"\x00\x01\x02", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400


def test_repo_open_source_and_kiro_compliance():
    assert (REPO_ROOT / "LICENSE").exists()
    assert "MIT License" in (REPO_ROOT / "LICENSE").read_text(encoding="utf-8")

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    ignored_lines = {
        line.strip()
        for line in gitignore.splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    assert ".kiro" not in ignored_lines
    assert ".kiro/" not in ignored_lines

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path
from typing import Dict, List

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.analyzer import ENGINE_VERSION, analyze_codebase, apply_resurrection_plan
from app.models import (
    AnalysisReport,
    AnalyzeRequest,
    FileInput,
    ResurrectApplyRequest,
    ResurrectApplyResponse,
    SampleDetail,
    SampleSummary,
)
from app.samples import get_sample, list_sample_summaries

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
KIRO_DIR = BASE_DIR / ".kiro"

ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".txt", ".yml", ".yaml"}
ALLOWED_BASENAMES = {"dockerfile", "requirements.txt", "package.json"}
MAX_UPLOAD_BYTES = 1_500_000  # 1.5 MB per file

app = FastAPI(
    title="Graveyard Shift",
    description="AI-assisted legacy code resurrection & incident post-mortem workbench (Kiroween 2026).",
    version="1.0.0",
)


def _sanitize_rel_path(raw_name: str) -> str:
    cleaned = raw_name.replace("\\", "/").lstrip("/")
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise HTTPException(status_code=400, detail=f"Invalid file path: {raw_name}")
    return "/".join(parts)


def _is_supported_file(rel_path: str) -> bool:
    lower = rel_path.lower()
    basename = lower.rsplit("/", 1)[-1]
    if basename in ALLOWED_BASENAMES or basename.startswith("dockerfile."):
        return True
    _, ext = os.path.splitext(lower)
    return ext in ALLOWED_EXTENSIONS


@app.get("/health")
def health() -> Dict[str, object]:
    return {
        "status": "ok",
        "service": "graveyard-shift",
        "version": "1.0.0",
        "engine": ENGINE_VERSION,
        "kiro_specs": (KIRO_DIR / "specs" / "graveyard-shift" / "requirements.md").exists(),
    }


@app.get("/api/samples", response_model=List[SampleSummary])
def api_list_samples() -> List[SampleSummary]:
    return list_sample_summaries()


@app.get("/api/samples/{sample_id}", response_model=SampleDetail)
def api_get_sample(sample_id: str) -> SampleDetail:
    sample = get_sample(sample_id)
    if not sample:
        raise HTTPException(status_code=404, detail=f"Sample '{sample_id}' not found")
    return sample


@app.post("/api/analyze", response_model=AnalysisReport)
def api_analyze(payload: AnalyzeRequest) -> AnalysisReport:
    if payload.sample_id:
        sample = get_sample(payload.sample_id)
        if not sample:
            raise HTTPException(status_code=404, detail=f"Sample '{payload.sample_id}' not found")
        project_name = payload.project_name or sample.name
        return analyze_codebase(project_name, sample.files)

    if not payload.files:
        raise HTTPException(status_code=400, detail="Provide either 'sample_id' or a non-empty 'files' list.")

    sanitized = [
        FileInput(path=_sanitize_rel_path(f.path), content=f.content)
        for f in payload.files
    ]
    return analyze_codebase(payload.project_name or "Uploaded Codebase", sanitized)


@app.post("/api/analyze/upload", response_model=AnalysisReport)
async def api_analyze_upload(
    files: List[UploadFile] = File(...),
    project_name: str = Form(default="Uploaded Legacy Service"),
) -> AnalysisReport:
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")

    collected: List[FileInput] = []
    for upload in files:
        raw_bytes = await upload.read()
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(
                status_code=413,
                detail=f"File '{upload.filename}' exceeds 1.5 MB limit.",
            )
        filename = upload.filename or "unnamed.py"
        if filename.lower().endswith(".zip"):
            try:
                with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                    for info in zf.infolist():
                        if info.is_dir():
                            continue
                        if info.file_size > MAX_UPLOAD_BYTES:
                            continue
                        safe_path = _sanitize_rel_path(info.filename)
                        if not _is_supported_file(safe_path):
                            continue
                        content = zf.read(info).decode("utf-8", errors="replace")
                        collected.append(FileInput(path=safe_path, content=content))
            except zipfile.BadZipFile:
                raise HTTPException(status_code=400, detail=f"Invalid ZIP archive: {filename}")
        else:
            safe_path = _sanitize_rel_path(filename)
            if not _is_supported_file(safe_path):
                raise HTTPException(
                    status_code=400,
                    detail=f"Unsupported file type: {safe_path}",
                )
            content = raw_bytes.decode("utf-8", errors="replace")
            collected.append(FileInput(path=safe_path, content=content))

    if not collected:
        raise HTTPException(
            status_code=400,
            detail="No supported source files (.py, .js, .ts, requirements.txt, package.json, Dockerfile) found.",
        )

    return analyze_codebase(project_name, collected)


@app.post("/api/resurrect/apply", response_model=ResurrectApplyResponse)
def api_resurrect_apply(payload: ResurrectApplyRequest) -> ResurrectApplyResponse:
    sanitized = [
        FileInput(path=_sanitize_rel_path(f.path), content=f.content)
        for f in payload.files
    ]
    return apply_resurrection_plan(
        project_name=payload.project_name,
        files=sanitized,
        step_ids=payload.step_ids,
    )


@app.get("/api/kiro/meta")
def api_kiro_meta() -> JSONResponse:
    specs_dir = KIRO_DIR / "specs" / "graveyard-shift"
    steering_dir = KIRO_DIR / "steering"
    hooks_dir = KIRO_DIR / "hooks"

    def _list_files(d: Path) -> List[str]:
        if not d.exists():
            return []
        return sorted(p.name for p in d.iterdir() if p.is_file())

    hooks_detail = []
    if hooks_dir.exists():
        for p in sorted(hooks_dir.glob("*.json")):
            try:
                parsed = json.loads(p.read_text(encoding="utf-8"))
                hooks_detail.append({
                    "file": p.name,
                    "name": parsed.get("name", p.stem),
                    "trigger": parsed.get("when", {}).get("type", "manual"),
                    "enabled": bool(parsed.get("enabled", True)),
                })
            except Exception:
                hooks_detail.append({"file": p.name, "name": p.stem, "trigger": "unknown", "enabled": False})

    return JSONResponse(
        {
            "present": KIRO_DIR.exists(),
            "specs": _list_files(specs_dir),
            "steering": _list_files(steering_dir),
            "hooks": hooks_detail,
        }
    )


# Mount static assets explicitly under /static and serve index.html at /
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/")
def serve_index() -> FileResponse:
    index_path = STATIC_DIR / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Frontend assets not built.")
    return FileResponse(str(index_path), media_type="text/html")

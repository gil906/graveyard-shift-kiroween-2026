# Technology Steering — Graveyard Shift

## Core Stack
- **Backend:** Python 3.11 + FastAPI + Pydantic v2 + Uvicorn (`0.0.0.0:8000`).
- **Static Analysis Engine:** Standard-library Python `ast` + deterministic JS/TS structural scanners + curated CVE/EOL advisory catalog (`app/cve_catalog.py`) + `difflib.unified_diff` patch generator.
- **Frontend:** Vanilla HTML5 + Modern CSS Grid/Flexbox + Zero-build ES6 JavaScript (`static/index.html`, `static/styles.css`, `static/app.js`) with custom interactive SVG Dependency Graveyard visualization.
- **Testing:** `pytest` + `httpx` (`fastapi.testclient.TestClient`) verifying every API endpoint, analyzer rule, upload guard, resurrection diff application, and static asset route.
- **Containerization:** Minimal `python:3.11-slim` `Dockerfile` running as non-root `appuser`, exposing port `8000`, with built-in `HEALTHCHECK` against `GET /health`.

## Engineering Standards
- Every API route must have explicit Pydantic request/response models and deterministic error handling (400/404/422, never unhandled 500s).
- File uploads must sanitize paths (strip leading slashes, reject `..` traversal) and enforce file-size limits.
- Static routes must never swallow `/api/*` or `/health`.
- CSS must enforce `box-sizing: border-box`, `min-width: 0` on grid children, and `overflow-x: hidden` / contained code scrollbars so `scrollWidth <= clientWidth` across Desktop (`1440×900`), Mobile (`390×844`), and unfolded Z Fold7 (`884×1104`).

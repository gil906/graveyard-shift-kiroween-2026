# Graveyard Shift

**Engineering teams inherit aging services haunted by unreachable code, EOL containers, unpatched CVEs, and silent `except:` traps that trigger 2:00 AM outages — Graveyard Shift turns any legacy codebase into a visual Dependency Graveyard, an incident post-mortem, and a one-click Resurrection Plan with reviewable unified diffs.**

Built for **Kiroween 2026** using **Kiro Spec-Driven Development** (`.kiro/specs/`, `.kiro/steering/`, and `.kiro/hooks/`). Runs 100% locally and deterministically with zero external API keys required.

- **Live Interactive Workbench:** https://graveyardshift.gilbertcv.com
- **Demo Video (1080p HD):** https://youtu.be/qGgUfX_laE8

![Graveyard Shift Legacy Restoration Workbench](docs/images/01-cover.jpg)

### Visual Overview

| Legacy System Restoration | Codebase Archaeology & Review | Automated Resurrection Pipeline |
| :---: | :---: | :---: |
| ![Graveyard Shift Restoration Workbench](docs/images/01-cover.jpg) | ![Graveyard Shift Codebase Archaeology](docs/images/02-workflow.jpg) | ![Graveyard Shift Architecture Diorama](docs/images/03-architecture.jpg) |

---

## How It Works in 30 Seconds

| Step | What You Do | What Graveyard Shift Delivers |
| :--- | :--- | :--- |
| **1. Pick or Upload** | Click one of 3 realistic haunted legacy repositories (or upload `.py`, `.js`, `requirements.txt`, `package.json`, `Dockerfile`, or `.zip`). | Instant Python AST + JS/TS + CVE/EOL static scan (`< 15 ms`) with a 0–100 **Haunt Score** and **A–F Health Grade**. |
| **2. Inspect Ghosts & Graph** | Hover any finding card or click any node in the **Dependency Graveyard** graph. | Cross-panel line highlighting in the source viewer, blast-radius edges, and a 5-stage **Incident Post-Mortem** timeline. |
| **3. Resurrect in 1 Click** | Review unified diffs in the **Resurrection Plan** tab and click **Resurrect All** (or **Apply Selected Fixes**). | Live patch application, instant Haunt Score drop (e.g., `100 (F) → 15 (A)`), and downloadable `.patch` + Markdown post-mortem exports. |

---

## Why Not Just Use Ctrl+F or a Basic Linter?

| Capability | `Ctrl+F` / `grep` | Single-Language Linter | **Graveyard Shift** |
| :--- | :---: | :---: | :---: |
| Cross-file dead-function & unreachable branch AST detection | No | Partial | **Yes** (Python AST + JS/TS) |
| Correlates CVEs (`PyYAML`, `PyJWT`, `lodash`, `minimist`) + EOL Docker images | No | No | **Yes** (curated advisory engine) |
| Interactive visual **Dependency Graveyard** blast-radius graph | No | No | **Yes** (clickable SVG graph) |
| Generates reviewable **unified diffs** & applies them live with re-scoring | No | Rarely | **Yes** (one-click `.patch` export) |
| Reconstructs an evidence-linked **Incident Post-Mortem** timeline | No | No | **Yes** (copyable Markdown) |

---

## How We Built It with Kiro (`/.kiro/`)

Graveyard Shift was engineered end-to-end with Kiro's spec-driven workflow, and the complete `/.kiro/` directory is tracked at repository root:

- **Specs (`.kiro/specs/graveyard-shift/`):**
  - `requirements.md` — EARS-format functional and non-functional requirements covering multi-source ingestion, Python AST & JS/TS ghost detection, CVE/EOL scanning, one-click diff resurrection, and zero horizontal overflow.
  - `design.md` — Complete system architecture, Haunt Score weighting formula, patch application engine, and responsive grid breakpoints.
  - `tasks.md` — Requirement-linked implementation checklist tracking all 9 engineering milestones.
- **Steering (`.kiro/steering/`):**
  - `product.md` — Defines the calm executive nocturnal aesthetic (max 3 hero status indicators, collapsible 3-step onboarding, deep telemetry tucked in the Inspector Drawer).
  - `tech.md` — Enforces offline determinism, upload path-traversal protection, and responsive CSS invariants.
  - `structure.md` — Documents strict module boundaries across `app/`, `static/`, and `tests/`.
- **Agent Hooks (`.kiro/hooks/`):**
  - `on-save-audit.json` — Automatically audits edited Python and CSS/JS files for hardcoded secrets, safe syntax-error handling, and horizontal overflow regressions.
  - `pre-commit-resurrection-check.json` — Verifies 100% `pytest` pass, MIT `LICENSE` presence, and `.kiro/` spec alignment before every commit.

---

## What Happens If Something Goes Wrong?

| Failure Mode | How Graveyard Shift Handles It |
| :--- | :--- |
| **Corrupted Python 2 / syntax-error file uploaded** | `ast.parse()` catches `SyntaxError`, logs a **Syntax Poltergeist** finding with the exact line number, and continues scanning all other files without crashing (HTTP 200, never 500). |
| **Malicious ZIP path traversal (`../etc/passwd`) or unsupported binary** | `_sanitize_rel_path()` and extension allow-lists reject unsafe paths and binaries cleanly with HTTP `400` / `413`. |
| **No external internet or API keys available** | 100% of AST parsing, CVE/EOL matching, graph building, diff generation, and post-mortem synthesis runs locally and deterministically. |
| **Empty resurrection step selection** | `POST /api/resurrect/apply` with `step_ids: []` returns an idempotent no-op with zero risk delta and unchanged files. |

---

## Quickstart

### Run with Docker (Recommended)
```bash
docker build -t graveyard-shift .
docker run --rm -p 8000:8000 graveyard-shift
# Open http://localhost:8000
```

### Run Locally (Python 3.11+)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Run Automated Tests
```bash
pytest -v
```

---

## Judge Verification Guide (Under 2 Minutes)

1. **Start the app** (`uvicorn app.main:app --port 8000` or Docker) and open `http://localhost:8000`.
2. **Verify immediate load (10s):** Confirm *Legacy Billing Daemon (2019)* loads automatically with a **Haunt Score of 100 (Grade F)** and a collapsible 3-step onboarding banner.
3. **Test cross-panel hover linking (20s):** In **Findings & Code**, hover any critical finding (e.g., *Unsafe `yaml.load()`*) — verify the right-side code viewer switches to `billing_worker.py` and highlights the exact line.
4. **Explore the Dependency Graveyard (20s):** Switch to the **Dependency Graveyard** tab and click `PyYAML 5.3` or `python:3.7-slim` — verify the right-hand Node Inspector displays the CVE/EOL details and safe target version.
5. **Run One-Click Resurrection (30s):** Click **Resurrect All** in the KPI strip (or review diffs in **Resurrection Plan** and click **Apply Selected Fixes**). Verify the Haunt Score drops dramatically and click **Download .patch** to inspect the real unified diff.
6. **Inspect Kiro Artifacts & Post-Mortem (20s):** Click **Incident Post-Mortem** to copy the Markdown timeline, then click **••• Inspector** in the top bar to view live engine telemetry and `.kiro/` specs, steering docs, and hooks.

---

## License

Released under the [MIT License](LICENSE).

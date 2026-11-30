# Technical Design — Graveyard Shift

## 1. System Architecture

```text
+-------------------------------------------------------------------+
|                  Browser SPA (static/index.html)                  |
|  - 3-Step Guided Onboarding Banner (collapsible)                  |
|  - Executive KPI Strip (Animated Haunt Score Ring + Grade)        |
|  - Tabs: Findings & Code | Resurrection Plan | Graveyard Graph |  |
|          Incident Post-Mortem                                     |
|  - Cross-Panel Hover Linking + Slide-Over Inspector Drawer (•••)  |
+---------------------------------+---------------------------------+
                                  | HTTP/JSON + Multipart
                                  v
+-------------------------------------------------------------------+
|                  FastAPI Backend (app/main.py)                    |
|  GET  /health                  GET  /api/samples[/{id}]           |
|  POST /api/analyze             POST /api/analyze/upload           |
|  POST /api/resurrect/apply     GET  /api/kiro/meta                |
+---------------------------------+---------------------------------+
                                  |
         +------------------------+------------------------+
         v                        v                        v
+------------------+   +--------------------+   +-------------------+
| AST & Heuristic  |   | CVE & EOL Catalog  |   | Resurrection Diff |
| Analyzer         |   | (app/cve_catalog)  |   | & Post-Mortem     |
| (app/analyzer)   |   | Python / Node /    |   | Synthesizer       |
| Python AST + JS  |   | Docker Base Images |   | Unified Diffs     |
+------------------+   +--------------------+   +-------------------+
```

## 2. Core Analysis Pipeline (`app/analyzer.py`)

### 2.1 Python AST Analysis
Using `ast.parse()` (with graceful syntax-error fallback so broken legacy files still get analyzed):
- **Dead Code:**
  - Collect all `ast.FunctionDef` / `ast.AsyncFunctionDef` names (excluding dunder methods, route handlers decorated with `@app.`/`@router.`, and `main`). Cross-reference all `ast.Name` / `ast.Attribute` references across the entire uploaded repository to flag unreferenced dead functions.
  - Inspect statement lists inside function bodies, loops, and branches for statements occurring after terminal `ast.Return`, `ast.Raise`, `ast.Break`, or `ast.Continue`.
  - Track imported symbols (`ast.Import`, `ast.ImportFrom`) against references in the same file to flag unused imports.
- **Architectural Ghosts & Security Traps:**
  - Bare `except:` (`handler.type is None`) or silent `except Exception: pass` swallowing production errors.
  - Unsafe calls: `eval()`, `exec()`, `pickle.loads()`, `yaml.load()` without `SafeLoader`, `subprocess.*(..., shell=True)`.
  - Hardcoded secrets matching credential assignment patterns (`SECRET_KEY`, `API_KEY`, `PASSWORD`, `TOKEN`).
  - Legacy zombie comments (`TODO`/`FIXME`/`HACK` referencing years <= 2023).

### 2.2 JavaScript / TypeScript Analysis
Deterministic line-and-block regex/structural scanner:
- Unused local `function foo()` declarations not referenced elsewhere in the project.
- Dangerous sinks: `eval(...)`, `.innerHTML =`.
- Silent failure traps: empty `catch (...) {}` blocks.
- Legacy `var ` declarations and multi-line commented-out dead code blocks.

### 2.3 Dependency & Container Rot Scanner (`app/cve_catalog.py`)
- **`requirements.txt`:** Parses `pkg==version`, `pkg>=version`, or unpinned `pkg`. Compares semantic version tuples against known vulnerable ceilings in `PYTHON_CVE_CATALOG`.
- **`package.json`:** Parses `dependencies` and `devDependencies` JSON blocks and compares against `NPM_CVE_CATALOG`.
- **`Dockerfile`:** Inspects `FROM <image>:<tag>` against `DOCKER_EOL_CATALOG` (e.g., `python:3.7`, `python:3.8`, `node:14`, `node:16`) and flags root-user containers missing a `USER` directive.

### 2.4 Haunt Score & Health Grade
```text
raw_points = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
  critical = 18, high = 11, medium = 6, low = 3
haunt_score = min(100, raw_points)
```
Grades:
- `0–15`: `A` (Healthy)
- `16–35`: `B` (Mildly Haunted)
- `36–55`: `C` (Needs Triage)
- `56–75`: `D` (Haunted)
- `76–100`: `F` (Critical Graveyard)

### 2.5 Resurrection Plan & Patch Engine
For each actionable finding group, the engine constructs a `ResurrectionStep` with:
- Exact line-level replacement rules (e.g., upgrading `PyYAML==5.3` -> `PyYAML==6.0.2`, replacing `yaml.load(x)` -> `yaml.safe_load(x)`, replacing bare `except:` -> `except Exception as exc: logger.exception("Unhandled error: %s", exc)`, removing dead functions/imports, upgrading `FROM python:3.7-slim` -> `FROM python:3.11-slim`).
- Standard `difflib.unified_diff` output for human review and `.patch` export.
- `apply_resurrection_plan()` executes selected steps cleanly on the file contents, re-runs `analyze_codebase()`, and returns the updated report + exact Haunt Score reduction.

## 3. Frontend Architecture (`static/`)
- **Zero-build vanilla ES modules** (`static/app.js`) + custom CSS design system (`static/styles.css`) for rock-solid reliability and instant Docker builds.
- **Responsive Grid Breakpoints:**
  - Desktop (`>= 1100px`): 2-column split workbench (`findings` + `code` / `graph` + `details`).
  - Foldable / Tablet (`768px–1099px`, including unfolded Z Fold7 `884×1104`): clean dual-pane layout with `minmax(0, 1fr)` to guarantee zero horizontal overflow.
  - Mobile (`< 768px`, including `390×844`): single-column stack with horizontal-safe scrolling inside `<pre>` code blocks only.
- **Cross-Panel Hover Linking:** Hovering a finding pill dispatches a shared `activeFindingId` highlight to both the source code line gutter and the corresponding node in the Dependency Graveyard SVG.

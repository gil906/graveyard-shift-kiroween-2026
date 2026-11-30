# Requirements Document — Graveyard Shift

## Introduction
Graveyard Shift is an AI-assisted legacy codebase resurrection and incident post-mortem workbench. Engineering teams inherit aging services filled with unreachable functions, EOL base images, unpatched CVEs, and silent exception handlers that trigger 2:00 AM production incidents. Graveyard Shift turns a raw repository upload or built-in sample into a prioritized Resurrection Plan with unified diff previews, an interactive Dependency Graveyard graph, and an evidence-linked Incident Post-Mortem timeline.

## Requirements

### Requirement 1: Multi-Source Codebase Ingestion
**User Story:** As a staff engineer or SRE, I want to either select a realistic haunted sample codebase in one click or upload my own legacy source files so that I can evaluate codebase health in seconds without configuring CI pipelines or external API keys.

#### Acceptance Criteria
1. WHEN a user opens the workbench, THE system SHALL list at least three multi-file haunted sample codebases (`billing-daemon-2019`, `checkout-monolith-v1`, `phantom-auth-service`) via `GET /api/samples`.
2. WHEN a user uploads one or more source files (`.py`, `.js`, `.ts`, `.json`, `.txt`, `Dockerfile`, or `.zip` archive) via `POST /api/analyze/upload`, THE system SHALL extract supported text files safely (rejecting path traversal and oversized binaries) and return a structured `AnalysisReport`.
3. WHEN a user submits a JSON file payload via `POST /api/analyze`, THE system SHALL validate the schema and run the full analysis pipeline deterministically offline.

### Requirement 2: Dead Code, Rotting Dependency, CVE, & Architectural Ghost Detection
**User Story:** As a maintainer of legacy services, I want deep static analysis that goes beyond string search so that I can identify unreachable code, unused functions, vulnerable packages, EOL containers, and silent failure traps.

#### Acceptance Criteria
1. WHEN analyzing Python (`.py`) files, THE analyzer SHALL parse the Abstract Syntax Tree (`ast`) to detect unused imports, unreferenced top-level functions, unreachable statements after `return`/`raise`/`break`/`continue`, bare `except:` clauses, unsafe deserialization (`yaml.load` without SafeLoader, `pickle.loads`), `eval`/`exec`, `subprocess(..., shell=True)`, and hardcoded secret literals.
2. WHEN analyzing JavaScript/TypeScript (`.js`, `.ts`) files, THE analyzer SHALL detect unused local functions, `eval()` execution sinks, `innerHTML` XSS sinks, empty `catch` blocks, legacy `var` declarations, and commented-out dead code blocks.
3. WHEN analyzing `requirements.txt`, `package.json`, or `Dockerfile`, THE analyzer SHALL match pinned versions and base images against the curated CVE & EOL catalog and report exact CVE identifiers, severity, and recommended safe versions.
4. THE analyzer SHALL compute a bounded `haunt_score` (0–100) and `health_grade` (`A`–`F`) derived transparently from finding severities.

### Requirement 3: One-Click Resurrection Plan & Diff Previews
**User Story:** As an engineering lead, I want concrete, reviewable patches rather than generic warnings so that my team can modernize a haunted service safely in minutes.

#### Acceptance Criteria
1. WHEN an analysis completes, THE system SHALL generate prioritized `ResurrectionStep` items, each containing effort level, projected `risk_reduction`, linked `finding_ids`, and a standard unified `diff_preview`.
2. WHEN a user invokes `POST /api/resurrect/apply` with selected step IDs (or all steps), THE system SHALL apply the corresponding safe transformations to the in-memory file set, re-score the codebase, and return updated files, before/after Haunt Scores, and a downloadable `.patch` bundle.
3. IF no steps are selected, THE system SHALL return the unchanged codebase with a zero risk delta without failing.

### Requirement 4: Interactive Dependency Graveyard Graph & Incident Post-Mortem
**User Story:** As an incident commander, I want to visualize how rotting dependencies and architectural ghosts connect to production failures so that I can explain root causes clearly in post-mortems.

#### Acceptance Criteria
1. THE analysis report SHALL include a `graph` object containing typed `nodes` (`file`, `package`, `runtime`, `ghost`) and `edges` (`imports`, `depends_on`, `runs_on`, `haunted_by`).
2. THE frontend SHALL render an interactive SVG Dependency Graveyard graph where hovering or clicking a node highlights connected edges and linked findings.
3. THE analysis report SHALL include a chronological `post_mortem` timeline connecting top critical/high findings to a concrete incident cascade, exportable as Markdown.

### Requirement 5: Calm Executive UI, Inspector Drawer, & Zero Horizontal Overflow
**User Story:** As a judge or engineering executive reviewing Graveyard Shift on desktop, mobile, or foldable devices, I want a clean, spacious interface free of clutter and layout breakage.

#### Acceptance Criteria
1. THE top hero header SHALL display at most 3 status indicators and move deep telemetry (parse timings, rule counts, `.kiro/` spec metadata, raw JSON) into a slide-over Inspector Drawer.
2. THE workbench SHALL display a collapsible 3-step guided onboarding banner (*1. Load or Upload → 2. Inspect Ghosts & Graph → 3. Preview Diffs & Resurrect*).
3. THE UI SHALL maintain `scrollWidth <= clientWidth` (0px horizontal overflow) across Desktop (`1440×900`), Mobile (`390×844`), and unfolded Z Fold7 (`884×1104`).

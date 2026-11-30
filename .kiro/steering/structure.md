# Repository Structure — Graveyard Shift

```text
devpost-kiroween-2026/
├── LICENSE                         # MIT License (repo root, publicly visible)
├── README.md                       # Judge-ready overview, 30s guide, Kiro deep-dive, verification
├── SUBMISSION.md                   # Complete Devpost submission narrative
├── Dockerfile                      # Non-root Python 3.11 container exposing :8000
├── requirements.txt                # Pinned Python dependencies
├── .gitignore                      # Ignores .venv, caches (NEVER ignores .kiro/)
├── .kiro/
│   ├── specs/graveyard-shift/
│   │   ├── requirements.md         # EARS-format functional & UX requirements
│   │   ├── design.md               # Architecture, AST pipeline, scoring & diff design
│   │   └── tasks.md                # Spec-linked implementation checklist
│   ├── steering/
│   │   ├── product.md              # Product vision, executive tone, UX invariants
│   │   ├── tech.md                 # Stack, security, and responsive layout rules
│   │   └── structure.md            # Directory conventions (this file)
│   └── hooks/
│       ├── on-save-audit.json      # Automated code/secret/CSS audit on file save
│       └── pre-commit-resurrection-check.json  # Pre-commit pytest & spec check
├── app/
│   ├── __init__.py
│   ├── main.py                     # FastAPI app, REST routes, upload handler, static mount
│   ├── models.py                   # Pydantic v2 schemas for reports, graph, diffs, post-mortem
│   ├── cve_catalog.py              # Curated Python, npm, and Docker EOL/CVE database
│   ├── analyzer.py                 # AST + JS + dependency analyzer, diff & post-mortem engine
│   └── samples.py                  # 3 realistic haunted legacy sample codebases
├── static/
│   ├── index.html                  # Executive dark-mode SPA shell
│   ├── styles.css                  # Responsive design system (Desktop, Mobile, Z Fold7)
│   └── app.js                      # Interactive workbench, SVG graveyard graph, Inspector drawer
├── demo/
│   └── narration.txt               # Pure spoken ~2m00s founder narration for TTS video
└── tests/
    └── test_graveyard_shift.py     # Comprehensive pytest suite
```

## Module Boundaries
- `app/models.py`: Data contracts only; no I/O or business logic.
- `app/cve_catalog.py`: Pure data & version-comparison helpers.
- `app/analyzer.py`: Pure analysis, graph generation, diff synthesis, and resurrection application.
- `app/samples.py`: Self-contained sample legacy repositories.
- `app/main.py`: Thin HTTP transport, upload validation, and `.kiro/` metadata reader.

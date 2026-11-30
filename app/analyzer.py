from __future__ import annotations

import ast
import difflib
import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from app.cve_catalog import (
    DOCKER_EOL_CATALOG,
    lookup_npm_advisory,
    lookup_python_advisory,
    total_catalog_entries,
)
from app.models import (
    AnalysisMetrics,
    AnalysisReport,
    DependencyEdge,
    DependencyGraph,
    DependencyNode,
    FileInput,
    Finding,
    PatchOperation,
    PostMortemEvent,
    ResurrectApplyResponse,
    ResurrectionStep,
    Severity,
    TelemetryInfo,
)

ENGINE_VERSION = "1.0.0-kiroween"

SEVERITY_WEIGHTS: Dict[Severity, int] = {
    "critical": 18,
    "high": 11,
    "medium": 6,
    "low": 3,
}

SECRET_VAR_RE = re.compile(
    r"(?i)^[ \t]*([A-Z0-9_]*(?:SECRET|TOKEN|API_KEY|PASSWORD|PASSWD)[A-Z0-9_]*)[ \t]*=[ \t]*(['\"])([^'\"]{8,})\2"
)
ZOMBIE_TODO_RE = re.compile(r"(?i)(?:#|//)\s*(TODO|FIXME|HACK|TEMP)\b.*?(201\d|202[0-3])")
JS_FUNC_RE = re.compile(r"^\s*(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
JS_EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]*\)\s*\{\s*\}")
JS_VAR_RE = re.compile(r"^\s*var\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=")
REQ_LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(?:(==|>=|<=|~=|!=|>|<)\s*([^\s;#]+))?")


def _grade_from_score(score: int) -> str:
    if score <= 15:
        return "A"
    if score <= 35:
        return "B"
    if score <= 55:
        return "C"
    if score <= 75:
        return "D"
    return "F"


def _make_unified_diff(file_path: str, old_content: str, new_content: str) -> str:
    diff_lines = list(
        difflib.unified_diff(
            old_content.splitlines(keepends=True),
            new_content.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            n=2,
        )
    )
    return "".join(diff_lines) if diff_lines else f"--- a/{file_path}\n+++ b/{file_path}\n"


def _apply_operations_to_text(content: str, ops: List[PatchOperation]) -> str:
    text = content
    # Apply delete_lines in reverse order so earlier line indices remain stable.
    delete_ops = [op for op in ops if op.mode == "delete_lines" and op.line_start is not None]
    other_ops = [op for op in ops if op.mode != "delete_lines"]

    for op in other_ops:
        if op.mode == "replace_text" and op.old_text is not None and op.new_text is not None:
            if op.old_text in text:
                text = text.replace(op.old_text, op.new_text, 1)
        elif op.mode == "replace_line" and op.line_start is not None and op.new_text is not None:
            lines = text.splitlines(keepends=True)
            idx = op.line_start - 1
            if 0 <= idx < len(lines):
                newline = "\n" if lines[idx].endswith("\n") else ""
                lines[idx] = op.new_text.rstrip("\r\n") + newline
                text = "".join(lines)
        elif op.mode == "append_line" and op.new_text is not None:
            if not text.endswith("\n"):
                text += "\n"
            text += op.new_text.rstrip("\r\n") + "\n"

    if delete_ops:
        lines = text.splitlines(keepends=True)
        for op in sorted(delete_ops, key=lambda o: o.line_start or 0, reverse=True):
            start_idx = max(0, (op.line_start or 1) - 1)
            end_idx = min(len(lines), op.line_end or (op.line_start or 1))
            if start_idx < end_idx:
                del lines[start_idx:end_idx]
        text = "".join(lines)

    return text


def _collect_all_identifiers(files: List[FileInput]) -> Dict[str, int]:
    """Count identifier occurrences across the entire repository for cross-file dead-code checks."""
    counts: Dict[str, int] = {}
    token_re = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
    for f in files:
        for tok in token_re.findall(f.content):
            counts[tok] = counts.get(tok, 0) + 1
    return counts


def _scan_python_file(
    file: FileInput,
    repo_ident_counts: Dict[str, int],
    findings: List[Finding],
    steps: List[ResurrectionStep],
    imports_out: List[Tuple[str, str]],
) -> Tuple[bool, int]:
    """Analyze a Python source file using stdlib AST + structural rules."""
    rules_checked = 10
    lines = file.content.splitlines()
    try:
        tree = ast.parse(file.content)
        parsed = True
    except SyntaxError as exc:
        parsed = False
        fid = f"F-{len(findings)+1:03d}"
        findings.append(
            Finding(
                id=fid,
                category="architectural_ghost",
                severity="high",
                title="Unparseable legacy Python syntax",
                file_path=file.path,
                line=exc.lineno or 1,
                description=f"Python 3.11 AST parser failed ({exc.msg}). Likely Python 2 relic or corrupted hotfix.",
                evidence=lines[(exc.lineno or 1) - 1] if lines and (exc.lineno or 1) <= len(lines) else "",
                remediation="Modernize syntax to Python 3.11 and run automated formatting.",
                risk_delta=SEVERITY_WEIGHTS["high"],
                ghost_type="Syntax Poltergeist",
            )
        )
        return parsed, rules_checked

    # Collect referenced names inside this file (excluding import statements themselves)
    used_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used_names.add(node.id)
        elif isinstance(node, ast.Attribute):
            used_names.add(node.attr)

    # 1. Track imports & unused imports
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".")[0]
                imports_out.append((file.path, alias.name.split(".")[0]))
                if local_name not in used_names:
                    fid = f"F-{len(findings)+1:03d}"
                    line_no = node.lineno
                    evidence = lines[line_no - 1] if line_no <= len(lines) else f"import {alias.name}"
                    findings.append(
                        Finding(
                            id=fid,
                            category="dead_code",
                            severity="low",
                            title=f"Unused import `{alias.name}`",
                            file_path=file.path,
                            line=line_no,
                            symbol=alias.name,
                            description=f"Module `{alias.name}` is imported in `{file.path}` but never referenced, bloating startup and hiding removed integrations.",
                            evidence=evidence.strip(),
                            remediation=f"Remove unused import `{alias.name}`.",
                            risk_delta=SEVERITY_WEIGHTS["low"],
                            ghost_type="Orphan Import",
                        )
                    )
                    op = PatchOperation(
                        file_path=file.path,
                        mode="delete_lines",
                        line_start=line_no,
                        line_end=line_no,
                    )
                    new_content = _apply_operations_to_text(file.content, [op])
                    steps.append(
                        ResurrectionStep(
                            id=f"S-{len(steps)+1:03d}",
                            priority=4,
                            title=f"Remove unused import `{alias.name}` in {file.path}",
                            category="dead_code",
                            severity="low",
                            file_path=file.path,
                            effort="Quick Win (2m)",
                            risk_reduction=SEVERITY_WEIGHTS["low"],
                            summary=f"Prune dead import `{alias.name}` from line {line_no}.",
                            diff_preview=_make_unified_diff(file.path, file.content, new_content),
                            finding_ids=[fid],
                            operations=[op],
                        )
                    )
        elif isinstance(node, ast.ImportFrom) and node.module:
            imports_out.append((file.path, node.module.split(".")[0]))

    # 2. Detect unreferenced top-level functions (excluding entrypoints/routes/dunders)
    protected_names = {"main", "handler", "app", "process_nightly_run", "authenticate_request"}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.name.startswith("_") or node.name in protected_names or node.decorator_list:
                continue
            # Identifier appears once in its own def; if count <= 1 across entire repo, it's dead code.
            if repo_ident_counts.get(node.name, 0) <= 1:
                fid = f"F-{len(findings)+1:03d}"
                start_ln = node.lineno
                end_ln = getattr(node, "end_lineno", start_ln) or start_ln
                evidence = lines[start_ln - 1].strip() if start_ln <= len(lines) else f"def {node.name}()"
                findings.append(
                    Finding(
                        id=fid,
                        category="dead_code",
                        severity="medium",
                        title=f"Unreferenced dead function `{node.name}()`",
                        file_path=file.path,
                        line=start_ln,
                        symbol=node.name,
                        description=f"Function `{node.name}` ({end_ln - start_ln + 1} lines) is never called anywhere in the codebase.",
                        evidence=evidence,
                        remediation=f"Excise dead function `{node.name}` or archive it behind version control history.",
                        risk_delta=SEVERITY_WEIGHTS["medium"],
                        ghost_type="Zombie Function",
                    )
                )
                op = PatchOperation(
                    file_path=file.path,
                    mode="delete_lines",
                    line_start=start_ln,
                    line_end=end_ln,
                )
                new_content = _apply_operations_to_text(file.content, [op])
                steps.append(
                    ResurrectionStep(
                        id=f"S-{len(steps)+1:03d}",
                        priority=3,
                        title=f"Excise dead function `{node.name}()` from {file.path}",
                        category="dead_code",
                        severity="medium",
                        file_path=file.path,
                        effort="Quick Win (2m)",
                        risk_reduction=SEVERITY_WEIGHTS["medium"],
                        summary=f"Delete unreferenced function `{node.name}` (lines {start_ln}-{end_ln}).",
                        diff_preview=_make_unified_diff(file.path, file.content, new_content),
                        finding_ids=[fid],
                        operations=[op],
                    )
                )

    # 3. Walk AST for unreachable statements, bare excepts, unsafe sinks
    for node in ast.walk(tree):
        # Unreachable statements in any body block
        for body_attr in ("body", "orelse", "finalbody"):
            stmts = getattr(node, body_attr, None)
            if isinstance(stmts, list) and len(stmts) >= 2:
                for idx, stmt in enumerate(stmts[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        dead_stmt = stmts[idx + 1]
                        dead_start = dead_stmt.lineno
                        dead_end = getattr(stmts[-1], "end_lineno", dead_start) or dead_start
                        fid = f"F-{len(findings)+1:03d}"
                        evidence = lines[dead_start - 1].strip() if dead_start <= len(lines) else ""
                        findings.append(
                            Finding(
                                id=fid,
                                category="dead_code",
                                severity="medium",
                                title=f"Unreachable code after `{type(stmt).__name__.lower()}`",
                                file_path=file.path,
                                line=dead_start,
                                description=f"Lines {dead_start}-{dead_end} can never execute because control flow terminates on line {stmt.lineno}.",
                                evidence=evidence,
                                remediation="Remove unreachable statements or restore intended control-flow ordering.",
                                risk_delta=SEVERITY_WEIGHTS["medium"],
                                ghost_type="Phantom Branch",
                            )
                        )
                        op = PatchOperation(
                            file_path=file.path,
                            mode="delete_lines",
                            line_start=dead_start,
                            line_end=dead_end,
                        )
                        new_content = _apply_operations_to_text(file.content, [op])
                        steps.append(
                            ResurrectionStep(
                                id=f"S-{len(steps)+1:03d}",
                                priority=3,
                                title=f"Remove unreachable dead branch in {file.path}:{dead_start}",
                                category="dead_code",
                                severity="medium",
                                file_path=file.path,
                                effort="Quick Win (2m)",
                                risk_reduction=SEVERITY_WEIGHTS["medium"],
                                summary=f"Strip unreachable statements on lines {dead_start}-{dead_end}.",
                                diff_preview=_make_unified_diff(file.path, file.content, new_content),
                                finding_ids=[fid],
                                operations=[op],
                            )
                        )
                        break

        # Bare except: swallowing exceptions
        if isinstance(node, ast.ExceptHandler) and node.type is None:
            line_no = node.lineno
            evidence = lines[line_no - 1] if line_no <= len(lines) else "except:"
            indent = re.match(r"^(\s*)", evidence).group(1)
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="architectural_ghost",
                    severity="high",
                    title="Bare `except:` silently swallows production failures",
                    file_path=file.path,
                    line=line_no,
                    description="Bare `except:` catches SystemExit/KeyboardInterrupt and masks runtime exceptions, turning outages into silent data loss.",
                    evidence=evidence.strip(),
                    remediation="Catch specific exceptions (`except Exception as exc:`) and emit structured error telemetry.",
                    risk_delta=SEVERITY_WEIGHTS["high"],
                    ghost_type="Silent Swallower",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_line",
                line_start=line_no,
                new_text=f"{indent}except Exception as exc:  # Resurrected: explicit exception capture",
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=2,
                    title=f"Replace bare `except:` with explicit handler in {file.path}:{line_no}",
                    category="architectural_ghost",
                    severity="high",
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS["high"],
                    summary="Stop silently swallowing system interrupts and tracebacks.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )

        # Unsafe function calls
        if isinstance(node, ast.Call):
            func_name = ""
            if isinstance(node.func, ast.Name):
                func_name = node.func.id
            elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"

            line_no = node.lineno
            evidence = lines[line_no - 1] if line_no <= len(lines) else func_name

            if func_name == "yaml.load":
                has_safe = any(kw.arg == "Loader" for kw in node.keywords)
                if not has_safe:
                    fid = f"F-{len(findings)+1:03d}"
                    findings.append(
                        Finding(
                            id=fid,
                            category="cve_vulnerability",
                            severity="critical",
                            title="Unsafe `yaml.load()` allows arbitrary code execution",
                            file_path=file.path,
                            line=line_no,
                            symbol="yaml.load",
                            cve_id="CVE-2020-14343",
                            description="Calling `yaml.load()` without `SafeLoader` instantiates arbitrary Python objects from untrusted input.",
                            evidence=evidence.strip(),
                            remediation="Replace `yaml.load(...)` with `yaml.safe_load(...)`.",
                            risk_delta=SEVERITY_WEIGHTS["critical"],
                            ghost_type="Deserialization Specter",
                        )
                    )
                    op = PatchOperation(
                        file_path=file.path,
                        mode="replace_text",
                        old_text="yaml.load(",
                        new_text="yaml.safe_load(",
                    )
                    new_content = _apply_operations_to_text(file.content, [op])
                    steps.append(
                        ResurrectionStep(
                            id=f"S-{len(steps)+1:03d}",
                            priority=1,
                            title=f"Replace unsafe `yaml.load()` with `yaml.safe_load()` in {file.path}",
                            category="cve_vulnerability",
                            severity="critical",
                            file_path=file.path,
                            effort="Quick Win (2m)",
                            risk_reduction=SEVERITY_WEIGHTS["critical"],
                            summary="Eliminate remote code execution vector in YAML parsing.",
                            diff_preview=_make_unified_diff(file.path, file.content, new_content),
                            finding_ids=[fid],
                            operations=[op],
                        )
                    )

            elif func_name == "pickle.loads":
                fid = f"F-{len(findings)+1:03d}"
                findings.append(
                    Finding(
                        id=fid,
                        category="cve_vulnerability",
                        severity="critical",
                        title="Unsafe `pickle.loads()` deserialization on untrusted session data",
                        file_path=file.path,
                        line=line_no,
                        symbol="pickle.loads",
                        description="Deserializing cookies or network payloads with `pickle.loads()` enables immediate remote code execution.",
                        evidence=evidence.strip(),
                        remediation="Replace `pickle.loads()` with signed JSON (`json.loads()`) and schema validation.",
                        risk_delta=SEVERITY_WEIGHTS["critical"],
                        ghost_type="Deserialization Specter",
                    )
                )
                op = PatchOperation(
                    file_path=file.path,
                    mode="replace_text",
                    old_text="pickle.loads(raw_bytes)",
                    new_text="json.loads(raw_bytes.decode('utf-8'))",
                )
                new_content = _apply_operations_to_text(file.content, [op])
                steps.append(
                    ResurrectionStep(
                        id=f"S-{len(steps)+1:03d}",
                        priority=1,
                        title=f"Replace `pickle.loads()` with safe JSON decoding in {file.path}",
                        category="cve_vulnerability",
                        severity="critical",
                        file_path=file.path,
                        effort="Guided Refactor (10m)",
                        risk_reduction=SEVERITY_WEIGHTS["critical"],
                        summary="Eliminate arbitrary code execution in session cookie hydration.",
                        diff_preview=_make_unified_diff(file.path, file.content, new_content),
                        finding_ids=[fid],
                        operations=[op],
                    )
                )

            elif func_name.startswith("subprocess.") and any(
                kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            ):
                fid = f"F-{len(findings)+1:03d}"
                findings.append(
                    Finding(
                        id=fid,
                        category="cve_vulnerability",
                        severity="high",
                        title="Command injection risk via `subprocess(..., shell=True)`",
                        file_path=file.path,
                        line=line_no,
                        symbol=func_name,
                        description="Passing interpolated strings to `shell=True` enables OS command injection.",
                        evidence=evidence.strip(),
                        remediation="Pass an explicit argument list with `shell=False`.",
                        risk_delta=SEVERITY_WEIGHTS["high"],
                        ghost_type="Shell Injection Phantom",
                    )
                )
                op = PatchOperation(
                    file_path=file.path,
                    mode="replace_text",
                    old_text="shell=True",
                    new_text="shell=False",
                )
                new_content = _apply_operations_to_text(file.content, [op])
                steps.append(
                    ResurrectionStep(
                        id=f"S-{len(steps)+1:03d}",
                        priority=2,
                        title=f"Disable `shell=True` in {file.path}:{line_no}",
                        category="cve_vulnerability",
                        severity="high",
                        file_path=file.path,
                        effort="Guided Refactor (10m)",
                        risk_reduction=SEVERITY_WEIGHTS["high"],
                        summary="Harden subprocess execution against shell metacharacter injection.",
                        diff_preview=_make_unified_diff(file.path, file.content, new_content),
                        finding_ids=[fid],
                        operations=[op],
                    )
                )

    # 4. Line-level scans: hardcoded secrets & zombie TODOs
    for idx, line in enumerate(lines, start=1):
        sec_m = SECRET_VAR_RE.match(line)
        if sec_m and "os.environ" not in line and "getenv" not in line:
            var_name = sec_m.group(1)
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="architectural_ghost",
                    severity="critical",
                    title=f"Hardcoded secret literal `{var_name}`",
                    file_path=file.path,
                    line=idx,
                    symbol=var_name,
                    description=f"Credential `{var_name}` is committed directly in source code instead of loaded from environment or secret manager.",
                    evidence=f"{var_name} = \"***REDACTED***\"",
                    remediation=f"Load `{var_name}` from `os.environ.get('{var_name}')` and rotate the exposed credential.",
                    risk_delta=SEVERITY_WEIGHTS["critical"],
                    ghost_type="Leaked Credential Ghost",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_line",
                line_start=idx,
                new_text=f'{var_name} = os.environ.get("{var_name}", "")',
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=1,
                    title=f"Externalize hardcoded `{var_name}` to env var in {file.path}",
                    category="architectural_ghost",
                    severity="critical",
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS["critical"],
                    summary=f"Replace committed literal `{var_name}` with `os.environ.get()`.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )

        todo_m = ZOMBIE_TODO_RE.search(line)
        if todo_m:
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="architectural_ghost",
                    severity="low",
                    title=f"Multi-year zombie `{todo_m.group(1)}` from {todo_m.group(2)}",
                    file_path=file.path,
                    line=idx,
                    description="Temporary workaround comment has lingered for years, signaling abandoned technical debt.",
                    evidence=line.strip(),
                    remediation="Resolve the underlying workaround or convert to a tracked issue.",
                    risk_delta=SEVERITY_WEIGHTS["low"],
                    ghost_type="Zombie Debt Marker",
                )
            )

    return parsed, rules_checked


def _scan_js_file(
    file: FileInput,
    repo_ident_counts: Dict[str, int],
    findings: List[Finding],
    steps: List[ResurrectionStep],
    imports_out: List[Tuple[str, str]],
) -> int:
    rules_checked = 7
    lines = file.content.splitlines()
    require_re = re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)""")
    import_re = re.compile(r"""from\s+['"]([^'"]+)['"]""")

    for line in lines:
        for req in require_re.findall(line) + import_re.findall(line):
            imports_out.append((file.path, req))

    comment_streak = 0
    comment_start = 0

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//") and any(kw in stripped for kw in ("function ", "return ", "const ", "var ")):
            if comment_streak == 0:
                comment_start = idx
            comment_streak += 1
        else:
            if comment_streak >= 2:
                fid = f"F-{len(findings)+1:03d}"
                findings.append(
                    Finding(
                        id=fid,
                        category="dead_code",
                        severity="low",
                        title="Commented-out legacy code cemetery",
                        file_path=file.path,
                        line=comment_start,
                        description=f"{comment_streak} consecutive lines of commented-out executable code clutter maintenance.",
                        evidence=lines[comment_start - 1].strip(),
                        remediation="Delete commented-out code; rely on Git history for archival.",
                        risk_delta=SEVERITY_WEIGHTS["low"],
                        ghost_type="Commented Relic",
                    )
                )
            comment_streak = 0

        fn_m = JS_FUNC_RE.match(line)
        if fn_m:
            fn_name = fn_m.group(1)
            if fn_name not in {"main", "handleCheckout"} and repo_ident_counts.get(fn_name, 0) <= 1:
                fid = f"F-{len(findings)+1:03d}"
                findings.append(
                    Finding(
                        id=fid,
                        category="dead_code",
                        severity="medium",
                        title=f"Unreferenced JS function `{fn_name}()`",
                        file_path=file.path,
                        line=idx,
                        symbol=fn_name,
                        description=f"Function `{fn_name}` is declared in `{file.path}` but never invoked across the project.",
                        evidence=stripped,
                        remediation=f"Remove dead function `{fn_name}`.",
                        risk_delta=SEVERITY_WEIGHTS["medium"],
                        ghost_type="Zombie Function",
                    )
                )
                # Locate closing brace for clean deletion
                end_ln = idx
                for j in range(idx, min(len(lines), idx + 20)):
                    if lines[j].strip() == "}":
                        end_ln = j + 1
                        break
                op = PatchOperation(
                    file_path=file.path,
                    mode="delete_lines",
                    line_start=idx,
                    line_end=end_ln,
                )
                new_content = _apply_operations_to_text(file.content, [op])
                steps.append(
                    ResurrectionStep(
                        id=f"S-{len(steps)+1:03d}",
                        priority=3,
                        title=f"Remove dead function `{fn_name}()` in {file.path}",
                        category="dead_code",
                        severity="medium",
                        file_path=file.path,
                        effort="Quick Win (2m)",
                        risk_reduction=SEVERITY_WEIGHTS["medium"],
                        summary=f"Delete unused legacy function `{fn_name}` (lines {idx}-{end_ln}).",
                        diff_preview=_make_unified_diff(file.path, file.content, new_content),
                        finding_ids=[fid],
                        operations=[op],
                    )
                )

        if "eval(" in line and not stripped.startswith("//"):
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="cve_vulnerability",
                    severity="critical",
                    title="Dynamic `eval()` enables arbitrary JavaScript execution",
                    file_path=file.path,
                    line=idx,
                    symbol="eval",
                    description="Evaluating user-supplied formulas with `eval()` allows full server-side code execution.",
                    evidence=stripped,
                    remediation="Replace `eval()` with a declarative discount rule map or safe numeric expression parser.",
                    risk_delta=SEVERITY_WEIGHTS["critical"],
                    ghost_type="Code Injection Specter",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_line",
                line_start=idx,
                new_text="  return Number(subtotal) * 0.1; // Resurrected: replaced unsafe eval()",
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=1,
                    title=f"Eliminate unsafe `eval()` in {file.path}:{idx}",
                    category="cve_vulnerability",
                    severity="critical",
                    file_path=file.path,
                    effort="Guided Refactor (10m)",
                    risk_reduction=SEVERITY_WEIGHTS["critical"],
                    summary="Replace dynamic `eval()` with deterministic numeric discount calculation.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )

        if ".innerHTML" in line and "=" in line and not stripped.startswith("//"):
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="cve_vulnerability",
                    severity="high",
                    title="Unsanitized `.innerHTML` assignment risks DOM XSS",
                    file_path=file.path,
                    line=idx,
                    symbol="innerHTML",
                    description="Concatenating customer input into `.innerHTML` permits reflected/stored Cross-Site Scripting.",
                    evidence=stripped,
                    remediation="Use `.textContent` or HTML-escaped templating instead of `.innerHTML`.",
                    risk_delta=SEVERITY_WEIGHTS["high"],
                    ghost_type="XSS Apparition",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_text",
                old_text="el.innerHTML =",
                new_text="el.textContent =",
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=2,
                    title=f"Replace unsafe `.innerHTML` with `.textContent` in {file.path}",
                    category="cve_vulnerability",
                    severity="high",
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS["high"],
                    summary="Prevent DOM XSS by switching HTML string interpolation to textContent.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )

        if JS_EMPTY_CATCH_RE.search(line):
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="architectural_ghost",
                    severity="high",
                    title="Empty `catch (err) {}` silently drops checkout errors",
                    file_path=file.path,
                    line=idx,
                    description="Swallowing exceptions leaves HTTP requests hanging without response or logs.",
                    evidence=stripped,
                    remediation="Log the structured error and return an HTTP 500 JSON response.",
                    risk_delta=SEVERITY_WEIGHTS["high"],
                    ghost_type="Silent Swallower",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_line",
                line_start=idx,
                new_text="  } catch (err) { console.error(err); res.status(500).json({ ok: false, error: 'checkout_failed' }); }",
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=2,
                    title=f"Handle swallowed exception in {file.path}:{idx}",
                    category="architectural_ghost",
                    severity="high",
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS["high"],
                    summary="Return explicit HTTP 500 error and log failure instead of hanging requests.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )

        if JS_VAR_RE.match(line):
            fid = f"F-{len(findings)+1:03d}"
            findings.append(
                Finding(
                    id=fid,
                    category="architectural_ghost",
                    severity="low",
                    title="Legacy ES5 `var` declaration with function hoisting",
                    file_path=file.path,
                    line=idx,
                    description="Legacy `var` leaks across block scopes; modern Node codebases standardize on `const`/`let`.",
                    evidence=stripped,
                    remediation="Replace `var` with `const`.",
                    risk_delta=SEVERITY_WEIGHTS["low"],
                    ghost_type="ES5 Relic",
                )
            )

    return rules_checked


def _scan_requirements(
    file: FileInput,
    findings: List[Finding],
    steps: List[ResurrectionStep],
    pkg_nodes: Dict[str, DependencyNode],
) -> int:
    rules_checked = 3
    lines = file.content.splitlines()
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = REQ_LINE_RE.match(stripped)
        if not m:
            continue
        pkg, _op, version = m.group(1), m.group(2), m.group(3)
        advisory = lookup_python_advisory(pkg, version)
        node_id = f"pkg:{pkg.lower()}"
        if advisory:
            fid = f"F-{len(findings)+1:03d}"
            sev: Severity = advisory.severity  # type: ignore[assignment]
            findings.append(
                Finding(
                    id=fid,
                    category="cve_vulnerability",
                    severity=sev,
                    title=f"{advisory.package} {version or 'unpinned'} — {advisory.cve_id}",
                    file_path=file.path,
                    line=idx,
                    symbol=advisory.package,
                    cve_id=advisory.cve_id,
                    description=advisory.description,
                    evidence=stripped,
                    remediation=f"Upgrade to `{advisory.package}=={advisory.safe_version}`.",
                    risk_delta=SEVERITY_WEIGHTS[sev],
                    ghost_type="Rotting Dependency",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_line",
                line_start=idx,
                new_text=f"{advisory.package}=={advisory.safe_version}",
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=1 if sev == "critical" else 2,
                    title=f"Upgrade {advisory.package} to {advisory.safe_version} ({advisory.cve_id})",
                    category="cve_vulnerability",
                    severity=sev,
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS[sev],
                    summary=f"Patch {advisory.cve_id} by upgrading {advisory.package} from {version or 'unpinned'} to {advisory.safe_version}.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )
            pkg_nodes[node_id] = DependencyNode(
                id=node_id,
                label=f"{advisory.package} {version or ''}".strip(),
                kind="package",
                status="critical" if sev == "critical" else "haunted",
                risk_score=SEVERITY_WEIGHTS[sev] * 5,
                version=version or "unpinned",
                latest_version=advisory.safe_version,
                cve_count=1,
                file_path=file.path,
                finding_ids=[fid],
            )
        else:
            pkg_nodes[node_id] = DependencyNode(
                id=node_id,
                label=f"{pkg} {version or ''}".strip(),
                kind="package",
                status="healthy",
                risk_score=0,
                version=version or "latest",
                latest_version=version or "latest",
                cve_count=0,
                file_path=file.path,
            )
    return rules_checked


def _scan_package_json(
    file: FileInput,
    findings: List[Finding],
    steps: List[ResurrectionStep],
    pkg_nodes: Dict[str, DependencyNode],
) -> int:
    rules_checked = 3
    try:
        data = json.loads(file.content)
    except json.JSONDecodeError:
        return rules_checked

    lines = file.content.splitlines()
    deps = {}
    for section in ("dependencies", "devDependencies"):
        if isinstance(data.get(section), dict):
            deps.update(data[section])

    for pkg, raw_ver in deps.items():
        version = str(raw_ver)
        line_no = 1
        for idx, l in enumerate(lines, start=1):
            if f'"{pkg}"' in l:
                line_no = idx
                break
        advisory = lookup_npm_advisory(pkg, version)
        node_id = f"pkg:{pkg.lower()}"
        if advisory:
            fid = f"F-{len(findings)+1:03d}"
            sev: Severity = advisory.severity  # type: ignore[assignment]
            findings.append(
                Finding(
                    id=fid,
                    category="cve_vulnerability",
                    severity=sev,
                    title=f"{advisory.package} {version} — {advisory.cve_id}",
                    file_path=file.path,
                    line=line_no,
                    symbol=advisory.package,
                    cve_id=advisory.cve_id,
                    description=advisory.description,
                    evidence=f'"{pkg}": "{version}"',
                    remediation=f'Upgrade `{pkg}` to `"{advisory.safe_version}"`.',
                    risk_delta=SEVERITY_WEIGHTS[sev],
                    ghost_type="Rotting Dependency",
                )
            )
            op = PatchOperation(
                file_path=file.path,
                mode="replace_text",
                old_text=f'"{pkg}": "{version}"',
                new_text=f'"{pkg}": "{advisory.safe_version}"',
            )
            new_content = _apply_operations_to_text(file.content, [op])
            steps.append(
                ResurrectionStep(
                    id=f"S-{len(steps)+1:03d}",
                    priority=1 if sev == "critical" else 2,
                    title=f"Upgrade npm package `{pkg}` to {advisory.safe_version} ({advisory.cve_id})",
                    category="cve_vulnerability",
                    severity=sev,
                    file_path=file.path,
                    effort="Quick Win (2m)",
                    risk_reduction=SEVERITY_WEIGHTS[sev],
                    summary=f"Patch {advisory.cve_id} in `package.json`.",
                    diff_preview=_make_unified_diff(file.path, file.content, new_content),
                    finding_ids=[fid],
                    operations=[op],
                )
            )
            pkg_nodes[node_id] = DependencyNode(
                id=node_id,
                label=f"{pkg} {version}",
                kind="package",
                status="critical" if sev == "critical" else "haunted",
                risk_score=SEVERITY_WEIGHTS[sev] * 5,
                version=version,
                latest_version=advisory.safe_version,
                cve_count=1,
                file_path=file.path,
                finding_ids=[fid],
            )
        else:
            pkg_nodes[node_id] = DependencyNode(
                id=node_id,
                label=f"{pkg} {version}",
                kind="package",
                status="healthy",
                risk_score=0,
                version=version,
                latest_version=version,
                cve_count=0,
                file_path=file.path,
            )
    return rules_checked


def _scan_dockerfile(
    file: FileInput,
    findings: List[Finding],
    steps: List[ResurrectionStep],
    pkg_nodes: Dict[str, DependencyNode],
) -> int:
    rules_checked = 2
    lines = file.content.splitlines()
    has_user = any(l.strip().upper().startswith("USER ") for l in lines)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.upper().startswith("FROM "):
            image = stripped.split()[1]
            node_id = f"runtime:{image}"
            matched = None
            for prefix, info in DOCKER_EOL_CATALOG.items():
                if image.lower().startswith(prefix):
                    matched = info
                    break
            if matched:
                safe_image, sev_str, reason = matched
                sev: Severity = sev_str  # type: ignore[assignment]
                fid = f"F-{len(findings)+1:03d}"
                findings.append(
                    Finding(
                        id=fid,
                        category="rotting_dependency",
                        severity=sev,
                        title=f"End-of-Life base image `{image}`",
                        file_path=file.path,
                        line=idx,
                        symbol=image,
                        description=reason,
                        evidence=stripped,
                        remediation=f"Migrate Dockerfile base image to `FROM {safe_image}`.",
                        risk_delta=SEVERITY_WEIGHTS[sev],
                        ghost_type="EOL Runtime Fossil",
                    )
                )
                op = PatchOperation(
                    file_path=file.path,
                    mode="replace_line",
                    line_start=idx,
                    new_text=f"FROM {safe_image}",
                )
                new_content = _apply_operations_to_text(file.content, [op])
                steps.append(
                    ResurrectionStep(
                        id=f"S-{len(steps)+1:03d}",
                        priority=1,
                        title=f"Upgrade EOL Docker base image `{image}` → `{safe_image}`",
                        category="rotting_dependency",
                        severity=sev,
                        file_path=file.path,
                        effort="Migration (30m)",
                        risk_reduction=SEVERITY_WEIGHTS[sev],
                        summary=f"Replace unmaintained `{image}` runtime with supported `{safe_image}`.",
                        diff_preview=_make_unified_diff(file.path, file.content, new_content),
                        finding_ids=[fid],
                        operations=[op],
                    )
                )
                pkg_nodes[node_id] = DependencyNode(
                    id=node_id,
                    label=image,
                    kind="runtime",
                    status="critical" if sev == "critical" else "haunted",
                    risk_score=90 if sev == "critical" else 65,
                    version=image,
                    latest_version=safe_image,
                    cve_count=1,
                    file_path=file.path,
                    finding_ids=[fid],
                )
            else:
                pkg_nodes[node_id] = DependencyNode(
                    id=node_id,
                    label=image,
                    kind="runtime",
                    status="healthy",
                    risk_score=0,
                    version=image,
                    latest_version=image,
                    cve_count=0,
                    file_path=file.path,
                )

    if not has_user:
        fid = f"F-{len(findings)+1:03d}"
        findings.append(
            Finding(
                id=fid,
                category="architectural_ghost",
                severity="medium",
                title="Container runs as `root` (missing `USER` directive)",
                file_path=file.path,
                line=max(1, len(lines)),
                description="Running legacy workloads as UID 0 expands container-escape blast radius during exploitation.",
                evidence=lines[-1].strip() if lines else "Dockerfile",
                remediation="Add a non-root `USER` instruction before `CMD`.",
                risk_delta=SEVERITY_WEIGHTS["medium"],
                ghost_type="Privileged Specter",
            )
        )
    return rules_checked


def _build_graph(
    files: List[FileInput],
    findings: List[Finding],
    pkg_nodes: Dict[str, DependencyNode],
    imports: List[Tuple[str, str]],
) -> DependencyGraph:
    nodes: Dict[str, DependencyNode] = {}
    edges: List[DependencyEdge] = []

    findings_by_file: Dict[str, List[Finding]] = {}
    for f in findings:
        findings_by_file.setdefault(f.file_path, []).append(f)

    for file in files:
        file_findings = findings_by_file.get(file.path, [])
        file_risk = min(100, sum(ff.risk_delta for ff in file_findings) * 2)
        if any(ff.severity == "critical" for ff in file_findings):
            status = "critical"
        elif any(ff.severity == "high" for ff in file_findings):
            status = "haunted"
        elif file_findings:
            status = "warning"
        else:
            status = "healthy"

        nodes[f"file:{file.path}"] = DependencyNode(
            id=f"file:{file.path}",
            label=file.path,
            kind="file",
            status=status,
            risk_score=file_risk,
            cve_count=sum(1 for ff in file_findings if ff.cve_id),
            file_path=file.path,
            finding_ids=[ff.id for ff in file_findings],
        )

    for pid, pnode in pkg_nodes.items():
        nodes[pid] = pnode
        if pnode.file_path and f"file:{pnode.file_path}" in nodes:
            edges.append(
                DependencyEdge(
                    source=f"file:{pnode.file_path}",
                    target=pid,
                    relation="runs_on" if pnode.kind == "runtime" else "depends_on",
                    haunted=pnode.status in ("haunted", "critical"),
                )
            )

    # Connect source files to imported local files or packages
    file_stem_map = {f.path.rsplit(".", 1)[0]: f.path for f in files}
    seen_edges: Set[Tuple[str, str]] = {(e.source, e.target) for e in edges}

    for src_path, mod in imports:
        src_id = f"file:{src_path}"
        cleaned_mod = mod.lstrip("./")
        if cleaned_mod in file_stem_map:
            tgt_id = f"file:{file_stem_map[cleaned_mod]}"
            if (src_id, tgt_id) not in seen_edges and src_id != tgt_id:
                seen_edges.add((src_id, tgt_id))
                edges.append(DependencyEdge(source=src_id, target=tgt_id, relation="imports", haunted=False))
        else:
            # Map python module aliases (yaml -> pyyaml, jwt -> pyjwt)
            alias_map = {"yaml": "pyyaml", "jwt": "pyjwt"}
            pkg_key = f"pkg:{alias_map.get(cleaned_mod.lower(), cleaned_mod.lower())}"
            if pkg_key in nodes and (src_id, pkg_key) not in seen_edges:
                seen_edges.add((src_id, pkg_key))
                edges.append(
                    DependencyEdge(
                        source=src_id,
                        target=pkg_key,
                        relation="imports",
                        haunted=nodes[pkg_key].status in ("haunted", "critical"),
                    )
                )

    # Add up to 3 high-impact architectural ghost nodes
    top_ghosts = [f for f in findings if f.category in ("architectural_ghost", "dead_code") and f.severity in ("critical", "high", "medium")][:3]
    for g in top_ghosts:
        gid = f"ghost:{g.id}"
        nodes[gid] = DependencyNode(
            id=gid,
            label=g.ghost_type,
            kind="ghost",
            status="critical" if g.severity == "critical" else "haunted",
            risk_score=min(100, g.risk_delta * 5),
            file_path=g.file_path,
            finding_ids=[g.id],
        )
        src_id = f"file:{g.file_path}"
        if src_id in nodes:
            edges.append(DependencyEdge(source=src_id, target=gid, relation="haunted_by", haunted=True))

    return DependencyGraph(nodes=list(nodes.values()), edges=edges)


def _build_post_mortem(
    project_name: str,
    findings: List[Finding],
    steps: List[ResurrectionStep],
    haunt_score: int,
) -> List[PostMortemEvent]:
    if not findings:
        return [
            PostMortemEvent(
                timestamp="02:00 UTC",
                phase="Resurrection",
                title="All systems nominal — zero active ghosts",
                detail=f"{project_name} passed AST, CVE, and runtime checks with no critical or high haunt vectors.",
            )
        ]

    sorted_f = sorted(findings, key=lambda f: SEVERITY_WEIGHTS[f.severity], reverse=True)
    primary = sorted_f[0]
    secondary = sorted_f[1] if len(sorted_f) > 1 else primary
    silent = next((f for f in sorted_f if "Swallower" in f.ghost_type or "except" in f.title.lower() or "catch" in f.title.lower()), secondary)
    eol_or_cve = next((f for f in sorted_f if f.category in ("cve_vulnerability", "rotting_dependency")), primary)

    events: List[PostMortemEvent] = [
        PostMortemEvent(
            timestamp="T-90d",
            phase="Latent Rot",
            title=f"Unpatched exposure accumulates in {eol_or_cve.file_path}",
            detail=f"{eol_or_cve.title}. {eol_or_cve.description}",
            linked_finding_id=eol_or_cve.id,
            file_path=eol_or_cve.file_path,
        ),
        PostMortemEvent(
            timestamp="02:14 UTC",
            phase="Trigger",
            title=f"Malformed production payload hits {primary.file_path}:{primary.line}",
            detail=f"{primary.title} — triggered under peak overnight batch load ({primary.evidence}).",
            linked_finding_id=primary.id,
            file_path=primary.file_path,
        ),
        PostMortemEvent(
            timestamp="02:15 UTC",
            phase="Silent Failure",
            title=f"Error telemetry suppressed at {silent.file_path}:{silent.line}",
            detail=f"{silent.title}. On-call alerts stay dark while failed transactions return misleading OK status.",
            linked_finding_id=silent.id,
            file_path=silent.file_path,
        ),
        PostMortemEvent(
            timestamp="03:02 UTC",
            phase="Blast Radius",
            title=f"Incident escalated — Haunt Score {haunt_score}/100 across {len(findings)} findings",
            detail=f"Downstream reconciliation detects missing records; engineers spend hours untangling dead branches and legacy wrappers.",
            linked_finding_id=secondary.id,
            file_path=secondary.file_path,
        ),
        PostMortemEvent(
            timestamp="03:10 UTC",
            phase="Resurrection",
            title=f"Graveyard Shift generates {len(steps)}-step automated Resurrection Plan",
            detail="One-click unified patches upgrade vulnerable dependencies, remove dead branches, and restore explicit error telemetry.",
        ),
    ]
    return events


def analyze_codebase(project_name: str, files: List[FileInput]) -> AnalysisReport:
    t0 = time.perf_counter()
    findings: List[Finding] = []
    steps: List[ResurrectionStep] = []
    pkg_nodes: Dict[str, DependencyNode] = {}
    imports: List[Tuple[str, str]] = []

    repo_ident_counts = _collect_all_identifiers(files)
    rules_evaluated = 0
    ast_files_parsed = 0
    js_files_scanned = 0
    manifests_scanned = 0
    total_lines = sum(len(f.content.splitlines()) for f in files)

    for f in files:
        lower = f.path.lower()
        basename = lower.rsplit("/", 1)[-1]
        if lower.endswith(".py"):
            parsed, rcount = _scan_python_file(f, repo_ident_counts, findings, steps, imports)
            if parsed:
                ast_files_parsed += 1
            rules_evaluated += rcount
        elif lower.endswith((".js", ".ts", ".jsx", ".tsx")):
            js_files_scanned += 1
            rules_evaluated += _scan_js_file(f, repo_ident_counts, findings, steps, imports)
        elif basename == "requirements.txt" or basename.endswith("requirements.txt"):
            manifests_scanned += 1
            rules_evaluated += _scan_requirements(f, findings, steps, pkg_nodes)
        elif basename == "package.json":
            manifests_scanned += 1
            rules_evaluated += _scan_package_json(f, findings, steps, pkg_nodes)
        elif basename == "dockerfile" or basename.startswith("dockerfile."):
            manifests_scanned += 1
            rules_evaluated += _scan_dockerfile(f, findings, steps, pkg_nodes)

    # Sort findings & steps by severity/priority
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_order[f.severity], f.file_path, f.line))
    steps.sort(key=lambda s: (s.priority, sev_order[s.severity], s.file_path))

    raw_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)
    haunt_score = min(100, raw_score)
    health_grade = _grade_from_score(haunt_score)

    reducible = sum(s.risk_reduction for s in steps)
    projected_score = max(0, haunt_score - reducible)

    metrics = AnalysisMetrics(
        files_scanned=len(files),
        total_lines=total_lines,
        total_findings=len(findings),
        dead_code_count=sum(1 for f in findings if f.category == "dead_code"),
        rotting_dependency_count=sum(1 for f in findings if f.category == "rotting_dependency"),
        cve_count=sum(1 for f in findings if f.category == "cve_vulnerability"),
        architectural_ghost_count=sum(1 for f in findings if f.category == "architectural_ghost"),
        critical_count=sum(1 for f in findings if f.severity == "critical"),
        high_count=sum(1 for f in findings if f.severity == "high"),
        medium_count=sum(1 for f in findings if f.severity == "medium"),
        low_count=sum(1 for f in findings if f.severity == "low"),
        projected_haunt_score=projected_score,
    )

    graph = _build_graph(files, findings, pkg_nodes, imports)
    post_mortem = _build_post_mortem(project_name, findings, steps, haunt_score)
    duration_ms = round((time.perf_counter() - t0) * 1000, 2)

    if haunt_score >= 60:
        summary = (
            f"{project_name} is heavily haunted (Score {haunt_score}/100, Grade {health_grade}) with "
            f"{metrics.critical_count} critical and {metrics.high_count} high findings across {len(files)} files. "
            f"Applying the {len(steps)}-step Resurrection Plan drops risk to {projected_score}/100."
        )
    elif haunt_score > 15:
        summary = (
            f"{project_name} shows moderate legacy rot (Score {haunt_score}/100, Grade {health_grade}) "
            f"with {metrics.total_findings} findings and {len(steps)} automated resurrection patches ready."
        )
    else:
        summary = (
            f"{project_name} is healthy (Score {haunt_score}/100, Grade {health_grade}) — "
            f"minimal technical debt detected across {len(files)} files."
        )

    return AnalysisReport(
        report_id=f"GS-{uuid.uuid4().hex[:8].upper()}",
        project_name=project_name,
        analyzed_at=datetime.now(timezone.utc).isoformat(),
        summary=summary,
        haunt_score=haunt_score,
        health_grade=health_grade,  # type: ignore[arg-type]
        metrics=metrics,
        files=files,
        findings=findings,
        graph=graph,
        resurrection_plan=steps,
        post_mortem=post_mortem,
        telemetry=TelemetryInfo(
            engine_version=ENGINE_VERSION,
            duration_ms=duration_ms,
            rules_evaluated=rules_evaluated,
            ast_files_parsed=ast_files_parsed,
            js_files_scanned=js_files_scanned,
            manifests_scanned=manifests_scanned,
            cve_catalog_entries=total_catalog_entries(),
        ),
    )


def apply_resurrection_plan(
    project_name: str,
    files: List[FileInput],
    step_ids: Optional[List[str]] = None,
) -> ResurrectApplyResponse:
    initial_report = analyze_codebase(project_name, files)
    selected_steps = (
        initial_report.resurrection_plan
        if step_ids is None
        else [s for s in initial_report.resurrection_plan if s.id in set(step_ids)]
    )

    # Group operations per file so line deletions & replacements don't collide
    ops_by_file: Dict[str, List[PatchOperation]] = {}
    for step in selected_steps:
        for op in step.operations:
            ops_by_file.setdefault(op.file_path, []).append(op)

    updated_files: List[FileInput] = []
    combined_diffs: List[str] = []

    for f in files:
        file_ops = ops_by_file.get(f.path, [])
        if file_ops:
            new_text = _apply_operations_to_text(f.content, file_ops)
            if new_text != f.content:
                combined_diffs.append(_make_unified_diff(f.path, f.content, new_text))
            updated_files.append(FileInput(path=f.path, content=new_text))
        else:
            updated_files.append(f)

    updated_report = analyze_codebase(project_name, updated_files)
    risk_reduced = max(0, initial_report.haunt_score - updated_report.haunt_score)

    return ResurrectApplyResponse(
        project_name=project_name,
        applied_step_ids=[s.id for s in selected_steps],
        before_haunt_score=initial_report.haunt_score,
        after_haunt_score=updated_report.haunt_score,
        before_grade=initial_report.health_grade,
        after_grade=updated_report.health_grade,
        risk_reduced=risk_reduced,
        combined_patch="\n".join(combined_diffs),
        updated_report=updated_report,
    )

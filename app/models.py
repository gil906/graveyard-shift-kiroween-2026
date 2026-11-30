from __future__ import annotations

from typing import Dict, List, Literal, Optional
from pydantic import BaseModel, Field


Severity = Literal["critical", "high", "medium", "low"]
FindingCategory = Literal[
    "dead_code",
    "rotting_dependency",
    "cve_vulnerability",
    "architectural_ghost",
    "incident_trigger",
]


class FileInput(BaseModel):
    path: str = Field(..., min_length=1, max_length=260)
    content: str = Field(..., max_length=250_000)


class AnalyzeRequest(BaseModel):
    project_name: Optional[str] = Field(default=None, max_length=120)
    sample_id: Optional[str] = Field(default=None, max_length=80)
    files: Optional[List[FileInput]] = Field(default=None)


class Finding(BaseModel):
    id: str
    category: FindingCategory
    severity: Severity
    title: str
    file_path: str
    line: int
    symbol: Optional[str] = None
    description: str
    evidence: str
    remediation: str
    risk_delta: int
    ghost_type: str
    cve_id: Optional[str] = None


class DependencyNode(BaseModel):
    id: str
    label: str
    kind: Literal["file", "package", "runtime", "ghost"]
    status: Literal["healthy", "warning", "haunted", "critical"]
    risk_score: int
    version: Optional[str] = None
    latest_version: Optional[str] = None
    cve_count: int = 0
    file_path: Optional[str] = None
    finding_ids: List[str] = Field(default_factory=list)


class DependencyEdge(BaseModel):
    source: str
    target: str
    relation: str
    haunted: bool = False


class DependencyGraph(BaseModel):
    nodes: List[DependencyNode]
    edges: List[DependencyEdge]


class PatchOperation(BaseModel):
    file_path: str
    mode: Literal["replace_line", "replace_text", "delete_lines", "append_line"]
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    old_text: Optional[str] = None
    new_text: Optional[str] = None


class ResurrectionStep(BaseModel):
    id: str
    priority: int
    title: str
    category: FindingCategory
    severity: Severity
    file_path: str
    effort: Literal["Quick Win (2m)", "Guided Refactor (10m)", "Migration (30m)"]
    risk_reduction: int
    summary: str
    diff_preview: str
    finding_ids: List[str] = Field(default_factory=list)
    operations: List[PatchOperation] = Field(default_factory=list)


class PostMortemEvent(BaseModel):
    timestamp: str
    phase: Literal["Latent Rot", "Trigger", "Silent Failure", "Blast Radius", "Resurrection"]
    title: str
    detail: str
    linked_finding_id: Optional[str] = None
    file_path: Optional[str] = None


class AnalysisMetrics(BaseModel):
    files_scanned: int
    total_lines: int
    total_findings: int
    dead_code_count: int
    rotting_dependency_count: int
    cve_count: int
    architectural_ghost_count: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    projected_haunt_score: int


class TelemetryInfo(BaseModel):
    engine_version: str
    duration_ms: float
    rules_evaluated: int
    ast_files_parsed: int
    js_files_scanned: int
    manifests_scanned: int
    cve_catalog_entries: int


class AnalysisReport(BaseModel):
    report_id: str
    project_name: str
    analyzed_at: str
    summary: str
    haunt_score: int
    health_grade: Literal["A", "B", "C", "D", "F"]
    metrics: AnalysisMetrics
    files: List[FileInput]
    findings: List[Finding]
    graph: DependencyGraph
    resurrection_plan: List[ResurrectionStep]
    post_mortem: List[PostMortemEvent]
    telemetry: TelemetryInfo


class ResurrectApplyRequest(BaseModel):
    project_name: str = Field(..., min_length=1, max_length=120)
    files: List[FileInput] = Field(..., min_length=1)
    step_ids: Optional[List[str]] = None


class ResurrectApplyResponse(BaseModel):
    project_name: str
    applied_step_ids: List[str]
    before_haunt_score: int
    after_haunt_score: int
    before_grade: str
    after_grade: str
    risk_reduced: int
    combined_patch: str
    updated_report: AnalysisReport


class SampleSummary(BaseModel):
    id: str
    name: str
    era: str
    stack: str
    tagline: str
    file_count: int
    incident_hook: str


class SampleDetail(SampleSummary):
    files: List[FileInput]

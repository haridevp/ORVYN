from datetime import datetime, timezone
from enum import Enum
from typing import Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER = {
    Severity.critical: 4,
    Severity.high: 3,
    Severity.medium: 2,
    Severity.low: 1,
    Severity.info: 0,
}


class ScannerName(str, Enum):
    nuclei = "nuclei"
    zap = "zap"
    nikto = "nikto"
    whatweb = "whatweb"
    nmap = "nmap"
    sslyze = "sslyze"
    wapiti = "wapiti"
    sqlmap = "sqlmap"
    ffuf = "ffuf"


class ScannerRunState(str, Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    error = "error"
    cancelled = "cancelled"


class ScannerFinding(BaseModel):
    """Unified finding shape every scanner wrapper must normalize into."""

    id: str = Field(default_factory=lambda: f"finding-{uuid4().hex[:10]}")
    tool: ScannerName | str
    target: str
    vulnerability: str
    severity: Severity
    description: str
    evidence: Optional[str] = None
    reference: Optional[str] = None
    confidence: Optional[int] = None


class ScanStartRequest(BaseModel):
    target: str = Field(..., min_length=3, description="Hostname, IP, or URL to assess")
    scanners: list[ScannerName] = Field(
        default_factory=lambda: [
            ScannerName.nuclei,
            ScannerName.zap,
            ScannerName.nikto,
            ScannerName.whatweb,
            ScannerName.nmap,
            ScannerName.sslyze,
            ScannerName.wapiti,
        ],
        description="Which scanners to run for this job",
    )
    profile: Literal["recon", "web", "full", "unlimited", "fast", "deep", "api", "server"] = "web"
    template: Optional[str] = Field(
        default=None,
        description="Optional vulnerability audit template ID (e.g. web_owasp_deep_audit, full_infrastructure_audit)",
    )
    in_scope: list[str] = Field(
        default_factory=list,
        description="Domains, subdomains, or wildcard patterns in scope (e.g. *.target.com)",
    )
    out_of_scope: list[str] = Field(
        default_factory=list,
        description="Excluded domains, endpoints, or keywords (e.g. logout, auth.*)",
    )
    enable_secondary_tools: Optional[bool] = Field(
        default=None,
        description="Trigger secondary security tools (sqlmap, ffuf, sslyze, wapiti, nuclei) based on findings",
    )
    requested_by: str = Field(default="panel-review-demo")


class ScannerProgress(BaseModel):
    tool: ScannerName
    status: ScannerRunState
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    findings_count: int = 0
    error: Optional[str] = None


class SeverityDistribution(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanStatusResponse(BaseModel):
    scan_id: str
    target: str
    profile: str
    template_id: Optional[str] = None
    template_name: Optional[str] = None
    overall_status: Literal["queued", "running", "completed", "error", "cancelled"]
    current_phase: Optional[str] = "initial_scanning"
    llm_decision: Optional[dict] = None
    rag_comparison_summary: Optional[dict] = None
    progress_pct: int = 0
    eta_seconds: Optional[int] = None
    elapsed_seconds: int = 0
    scanners: list[ScannerProgress]
    live_findings: list[ScannerFinding] = Field(default_factory=list)
    findings_count: int = 0
    correlated_count: int = 0
    before_fp_count: int = 0
    after_fp_count: int = 0
    filtered_false_positives_count: int = 0
    duplicate_groups: int = 0
    mcp_executions: list[dict] = Field(default_factory=list)
    severity_distribution: SeverityDistribution = Field(default_factory=SeverityDistribution)
    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)
    created_at: str
    updated_at: str


class CorrelatedFinding(BaseModel):
    """A consolidated finding after de-duplication/correlation across tools."""

    correlation_id: str
    target: str
    vulnerability: str
    severity: Severity
    confidence: int = Field(..., ge=0, le=100)
    contributing_tools: list[ScannerName | str]
    canonical_signature: Optional[str] = None
    fp_filter_reason: Optional[str] = None
    conflicting_severity: bool
    description: str
    evidence: list[str]
    reference: Optional[str] = None
    source_finding_ids: list[str]

    # AI RAG Validator & Triage enrichment (Module 3 / Ollama Qwen 2.5)
    ai_verdict: Optional[str] = None
    ai_judge_reasoning: Optional[str] = None
    ai_threat_explanation: Optional[str] = None
    ai_remediation: Optional[str] = None
    ai_validated_severity: Optional[str] = None
    ai_confidence: Optional[int] = None
    ai_status: Optional[str] = "pending"
    ai_cve_citations: list[str] = Field(default_factory=list)
    ai_cwe_citations: list[str] = Field(default_factory=list)
    ai_owasp_citations: list[str] = Field(default_factory=list)
    ai_references: list[str] = Field(default_factory=list)


class ScanResultsResponse(BaseModel):
    scan_id: str
    target: str
    profile: Optional[str] = None
    template_id: Optional[str] = None
    template_name: Optional[str] = None
    overall_status: str
    current_phase: Optional[str] = "completed"
    llm_decision: Optional[dict] = None
    rag_comparison_summary: Optional[dict] = None
    raw_findings: list[ScannerFinding]
    correlated_findings: list[CorrelatedFinding]
    pre_filter_findings: list[CorrelatedFinding] = Field(default_factory=list)
    filtered_false_positives: list[CorrelatedFinding] = Field(default_factory=list)
    severity_distribution: SeverityDistribution
    before_severity_distribution: Optional[SeverityDistribution] = None
    after_severity_distribution: Optional[SeverityDistribution] = None
    duplicate_groups: int
    mcp_executions: list[dict] = Field(default_factory=list)
    lifecycle_summary: Optional[dict] = None
    in_scope: list[str] = Field(default_factory=list)
    out_of_scope: list[str] = Field(default_factory=list)
    logs: list[str] = Field(default_factory=list)


class TriageResult(BaseModel):
    target: str
    vulnerability: str
    validated_severity: str
    confidence_score: int
    threat_explanation: str
    remediation_guidance: str
    retrieved_references: list[str] = Field(default_factory=list)
    status: str
    verdict: str = Field(default="CONFIRMED_VULNERABILITY")
    judge_reasoning: str = Field(default="")
    cve_citations: list[str] = Field(default_factory=list)
    cwe_citations: list[str] = Field(default_factory=list)
    owasp_citations: list[str] = Field(default_factory=list)


class TemplateSelectionDecision(BaseModel):
    selected_template_id: str
    template_name: str
    confidence: int
    reasoning: str
    recommended_nuclei_tags: list[str] = Field(default_factory=list)
    is_llm_decided: bool = True


TemplateSelectionResult = TemplateSelectionDecision


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

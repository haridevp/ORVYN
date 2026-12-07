from pydantic import BaseModel, Field
from typing import Optional, List, Dict

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

class ScannerFinding(BaseModel):
    tool: str
    target: str
    vulnerability: str
    severity: str
    description: str
    evidence: Optional[str] = None
    reference: Optional[str] = None
    confidence: Optional[int] = None

class TriageResult(BaseModel):
    target: str
    vulnerability: str
    validated_severity: str
    confidence_score: int
    threat_explanation: str
    remediation_guidance: str
    retrieved_references: List[str] = Field(default_factory=list)
    status: str
    verdict: str = Field(
        default="CONFIRMED_VULNERABILITY",
        description="Formal RAG Validator verdict: CONFIRMED_VULNERABILITY, SUSPECTED_VULNERABILITY, FALSE_POSITIVE, INFORMATIONAL_FINDING, INSUFFICIENT_EVIDENCE"
    )
    judge_reasoning: str = Field(
        default="",
        description="Technical rationale and evaluation from the AI Security Judge"
    )
    cve_citations: List[str] = Field(
        default_factory=list,
        description="Authoritative CVE identifiers and NVD citations"
    )
    cwe_citations: List[str] = Field(
        default_factory=list,
        description="Authoritative CWE classifications and MITRE citations"
    )
    owasp_citations: List[str] = Field(
        default_factory=list,
        description="Authoritative OWASP Top 10 categories and citations"
    )

class HistoricalScanRequest(BaseModel):
    scan_id: str
    previous_scan_id: Optional[str] = None
    target: str
    findings: List[ScannerFinding]

class ScanRunRecord(BaseModel):
    scan_id: str
    target: str
    scanner_tools_used: str
    findings: List[ScannerFinding]
    confirmed_resolved_fingerprints: List[str] = Field(default_factory=list)

class FindingSummary(BaseModel):
    vulnerability_title: str
    severity: str
    status: str
    canonical_signature: Optional[str] = None
    evidence_hash: Optional[str] = None

class ScanSummary(BaseModel):
    scan_id: str
    timestamp: str
    scanner_tools_used: str
    total_findings: int
    findings_summary: List[FindingSummary]

class DeltaReport(BaseModel):
    target: str
    previous_scan_id: str
    current_scan_id: str
    new_findings: List[ScannerFinding]
    persistent_findings: List[ScannerFinding]
    resolved_findings: List[ScannerFinding]
    not_observed_findings: List[ScannerFinding] = Field(default_factory=list)
    recurring_findings: List[ScannerFinding] = Field(default_factory=list)
    summary: Dict[str, int]

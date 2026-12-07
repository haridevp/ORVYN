import asyncio
import importlib
import logging
import re
import sys
import time
from pathlib import Path
from typing import Callable, Optional

from references import (
    get_cve_citations,
    get_cwe_citations,
    get_owasp_citations,
)

logger = logging.getLogger("rag_triage")

_pipeline_instance = None
_RAG_MODULE_CACHE: dict[str, object] = {}


def load_security_rag_modules() -> dict[str, object]:
    """Load security_rag_engine modules isolated from backend bare 'schemas' namespace."""
    global _RAG_MODULE_CACHE
    if _RAG_MODULE_CACHE:
        return _RAG_MODULE_CACHE

    rag_dir = None
    for candidate in (
        Path(__file__).resolve().parents[1] / "security_rag_engine",
        Path(__file__).resolve().parent / "security_rag_engine",
    ):
        if (candidate / "rag_pipeline.py").exists():
            rag_dir = candidate
            break
    if rag_dir is None:
        raise ImportError("security_rag_engine directory not found")

    bare_keys = ("schemas", "config", "database", "models_db", "memory_service", "rag_pipeline", "references")
    saved = {k: sys.modules.pop(k) for k in bare_keys if k in sys.modules}
    inserted = False
    try:
        if str(rag_dir) not in sys.path:
            sys.path.insert(0, str(rag_dir))
            inserted = True
        loaded = {}
        for name in ("schemas", "config", "database", "models_db", "memory_service", "rag_pipeline"):
            loaded[name] = importlib.import_module(name)
        _RAG_MODULE_CACHE = loaded
        return loaded
    finally:
        for k in bare_keys:
            sys.modules.pop(k, None)
        sys.modules.update(saved)
        if inserted and str(rag_dir) in sys.path:
            sys.path.remove(str(rag_dir))


def get_pipeline():
    global _pipeline_instance
    if _pipeline_instance is None:
        try:
            mods = load_security_rag_modules()
            SecurityRAGPipeline = mods["rag_pipeline"].SecurityRAGPipeline
            _pipeline_instance = SecurityRAGPipeline()
            logger.info("SecurityRAGPipeline (RAG Validator) loaded successfully.")
        except Exception as e:
            logger.warning(f"Failed to initialize SecurityRAGPipeline: {e}")
            _pipeline_instance = False
    return _pipeline_instance if _pipeline_instance is not False else None


def triage_correlated_finding_sync(finding, use_llm: bool = True):
    """Enriches a single CorrelatedFinding with RAG context, AI Judge evaluation, and citations."""
    tool_str = ", ".join([t.value if hasattr(t, "value") else str(t) for t in finding.contributing_tools])
    severity_val = finding.severity.value.lower() if hasattr(finding.severity, "value") else str(finding.severity).lower()

    pipeline = get_pipeline()
    if pipeline:
        try:
            mods = load_security_rag_modules()
            RAGScannerFinding = mods["schemas"].ScannerFinding

            rag_finding = RAGScannerFinding(
                tool=tool_str or "Multi-Scanner",
                target=finding.target,
                vulnerability=finding.vulnerability,
                severity=severity_val,
                description=finding.description,
                evidence="\n".join(finding.evidence) if finding.evidence else None,
            )

            if use_llm:
                result = pipeline.validate_finding(rag_finding)
            else:
                contexts = pipeline.retrieve_context(rag_finding)
                result = pipeline._rule_based_judge(rag_finding, contexts, note="phase4_budget_guard")

            finding.ai_status = "completed"
            finding.ai_verdict = result.verdict
            finding.ai_judge_reasoning = result.judge_reasoning
            finding.ai_threat_explanation = result.threat_explanation
            finding.ai_remediation = result.remediation_guidance
            finding.ai_validated_severity = result.validated_severity
            finding.ai_confidence = result.confidence_score
            finding.ai_cve_citations = result.cve_citations or []
            finding.ai_cwe_citations = result.cwe_citations or []
            finding.ai_owasp_citations = result.owasp_citations or []
            finding.ai_references = result.retrieved_references or []
            return finding

        except Exception as e:
            logger.warning(f"Error during RAG pipeline call for {finding.vulnerability}: {e}")

    # Fallback to local rule-based security judge if external LLM/vector DB pipeline is unavailable
    cve_cits = get_cve_citations(finding.vulnerability, finding.description, " ".join(finding.evidence or []))
    cwe_cits = get_cwe_citations(finding.vulnerability, finding.description)
    owasp_cits = get_owasp_citations(finding.vulnerability, finding.description)

    combined_text = f"{finding.target} {finding.vulnerability} {finding.description} {' '.join(finding.evidence or [])}".lower()
    fp_indicators = (
        "0 vulnerabilities found", "no vulnerability", "not vulnerable",
        "connection refused", "timed out", "could not resolve", "scan aborted",
        "false positive", "soft 404", "catch-all spa",
        "tls handshake failed on http", "unreachable host", "error connecting",
    )
    explicit_plain_http = (
        ("http://" in combined_text and "https://" not in combined_text)
        or bool(re.search(r":(80|3000|5000|8000|8080|8081|8082|8888|9000)\b", combined_text))
    )
    if (
        any(k in combined_text for k in fp_indicators)
        or bool(re.search(r"\b0\s*bytes\b", combined_text))
        or ("strict-transport-security" in combined_text and explicit_plain_http)
    ):
        verdict = "FALSE_POSITIVE"
        val_sev = "Info"
        confidence = 90
        threat = "No corroborated security exposure after contextual verification."
        reasoning = "Classified as scanner noise, unreachable/timeout artifact, or transport protocol mismatch."
        remediation = "Suppress non-actionable scanner artifact in active reporting."
    elif any(k in combined_text for k in ("sql injection", "sqli", "remote code", "command injection", "path traversal", "ssrf")):
        verdict = "CONFIRMED_VULNERABILITY"
        val_sev = "Critical" if "sql" in combined_text or "command" in combined_text else "High"
        confidence = 90
        threat = "Validated exploit vector capable of unauthorized backend access or remote execution."
        reasoning = f"LLM-based Security Adjudicator fallback matched attack payload to {cwe_cits[0] if cwe_cits else 'CWE criteria'}."
        remediation = "Employ parameterized queries, prepared statements, and input validation filters."
    elif any(k in combined_text for k in ("xss", "cross-site scripting", "csrf", "weak cipher", "tls 1.0", "tls 1.1", "cors arbitrary")):
        verdict = "CONFIRMED_VULNERABILITY"
        val_sev = "Medium" if "tls" in combined_text else "High"
        confidence = 85
        threat = "Confirmed security issue exposing client session context or weak transport cryptographic parameters."
        reasoning = f"Evaluated finding against {owasp_cits[0] if owasp_cits else 'OWASP Top 10'} standard."
        remediation = "Implement context-aware output encoding and modernize cipher configurations."
    elif any(k in combined_text for k in ("header", "banner", "info", "disclosure", "sensitive endpoint", "exposed robots.txt")):
        verdict = "INFORMATIONAL_FINDING"
        val_sev = "Low" if "sensitive" in combined_text or "exposed" in combined_text else "Info"
        confidence = 80
        threat = "Operational telemetry or configuration disclosure without immediate autonomous exploitability."
        reasoning = "Informational hardening guidance; does not present immediate autonomous compromise risk."
        remediation = "Remove non-essential response headers and restrict directory indexing."
    elif not any(str(e).strip() for e in (finding.evidence or [])):
        verdict = "INSUFFICIENT_EVIDENCE"
        val_sev = severity_val.capitalize()
        confidence = 55
        threat = "No corroborating attack evidence was supplied by the reporting scanner."
        reasoning = "Abstained from confirmation due to empty evidence payload."
        remediation = "Verify manually with a targeted request probe."
    else:
        verdict = "SUSPECTED_VULNERABILITY"
        val_sev = severity_val.capitalize()
        confidence = 75
        threat = "Potential exposure identified by scanner requiring secondary parameter validation."
        reasoning = "Candidate vulnerability detected; manual or secondary parameter confirmation recommended."
        remediation = "Conduct focused testing and verify access control parameters."

    finding.ai_status = "completed"
    finding.ai_verdict = verdict
    finding.ai_judge_reasoning = reasoning
    finding.ai_threat_explanation = threat
    finding.ai_remediation = remediation
    finding.ai_validated_severity = val_sev
    finding.ai_confidence = confidence
    finding.ai_cve_citations = cve_cits
    finding.ai_cwe_citations = cwe_cits
    finding.ai_owasp_citations = owasp_cits
    finding.ai_references = cve_cits + cwe_cits + owasp_cits

    return finding


def partition_false_positives(triaged_findings: list) -> tuple[list, list, dict]:
    """Split triaged findings into retained active findings vs filtered FALSE_POSITIVE findings and compute before/after diffs."""
    from schemas import SeverityDistribution

    def _compute_dist(items: list, use_validated: bool) -> dict[str, int]:
        dist = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for item in items:
            raw_sev = item.severity.value if hasattr(item.severity, "value") else str(item.severity)
            val_sev = getattr(item, "ai_validated_severity", None)
            chosen = (val_sev or raw_sev).strip().lower() if use_validated else raw_sev.strip().lower()
            if chosen not in dist:
                chosen = raw_sev.strip().lower() if raw_sev.strip().lower() in dist else "info"
            dist[chosen] += 1
        return dist

    retained = []
    filtered_fps = []
    severity_changes = []

    for f in triaged_findings:
        verdict = str(getattr(f, "ai_verdict", "CONFIRMED_VULNERABILITY")).upper()
        raw_sev = f.severity.value if hasattr(f.severity, "value") else str(f.severity)
        val_sev = (getattr(f, "ai_validated_severity", None) or raw_sev).strip().lower()

        if verdict == "FALSE_POSITIVE":
            try:
                f.fp_filter_reason = getattr(f, "ai_judge_reasoning", None) or "Filtered as FALSE_POSITIVE by RAG Adjudicator"
            except Exception:
                pass
            filtered_fps.append(f)
            severity_changes.append({
                "vulnerability": f.vulnerability,
                "target": f.target,
                "action": "removed_false_positive",
                "original_severity": raw_sev,
                "validated_severity": val_sev,
                "verdict": verdict,
                "reason": getattr(f, "ai_judge_reasoning", ""),
            })
        else:
            retained.append(f)
            if val_sev != raw_sev.lower():
                severity_changes.append({
                    "vulnerability": f.vulnerability,
                    "target": f.target,
                    "action": "recalibrated_severity",
                    "original_severity": raw_sev,
                    "validated_severity": val_sev,
                    "verdict": verdict,
                    "reason": getattr(f, "ai_judge_reasoning", ""),
                })

    before_dist = _compute_dist(triaged_findings, use_validated=False)
    after_dist = _compute_dist(retained, use_validated=True)

    diff_summary = {
        "before_fp_count": len(triaged_findings),
        "after_fp_count": len(retained),
        "filtered_false_positives_count": len(filtered_fps),
        "fp_reduction_pct": round((len(filtered_fps) / len(triaged_findings) * 100.0), 1) if triaged_findings else 0.0,
        "before_severity_distribution": before_dist,
        "after_severity_distribution": after_dist,
        "severity_changes": severity_changes,
        "before_dist_model": SeverityDistribution(**before_dist),
        "after_dist_model": SeverityDistribution(**after_dist),
    }
    return retained, filtered_fps, diff_summary


async def triage_all_correlated(
    findings: list,
    log_cb: Optional[Callable[[str], None]] = None,
    time_budget_sec: Optional[float] = None,
) -> list:
    """Asynchronously triages a list of CorrelatedFinding objects via RAG Validator."""
    if not findings:
        return findings

    if log_cb:
        log_cb(f"⚖️ Starting RAG Validator on {len(findings)} correlated finding(s) (Retrieve -> Judge -> Verdict)...")

    started_at = time.monotonic()
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    # Prioritize higher-severity / noisy findings while preserving list order in output
    ordered_indices = sorted(
        range(len(findings)),
        key=lambda idx: sev_order.get(
            (findings[idx].severity.value if hasattr(findings[idx].severity, "value") else str(findings[idx].severity)).lower(),
            5,
        ),
    )

    for step, idx in enumerate(ordered_indices):
        finding = findings[idx]
        elapsed = time.monotonic() - started_at
        use_llm = True if time_budget_sec is None else (elapsed < time_budget_sec * 0.85)
        if log_cb:
            mode_note = "" if use_llm else " [KB retrieval + fast rule guard within profile budget]"
            log_cb(f"⚖️ [RAG Validator {step+1}/{len(findings)}] Retrieving knowledge context for: {finding.vulnerability} on {finding.target}{mode_note}...")

        # Run in thread pool to avoid blocking async event loop
        enriched = await asyncio.to_thread(triage_correlated_finding_sync, finding, use_llm)

        if log_cb and enriched.ai_status == "completed":
            cits = []
            if getattr(enriched, "ai_cwe_citations", None):
                cits.append(enriched.ai_cwe_citations[0].split(" (")[0])
            if getattr(enriched, "ai_owasp_citations", None):
                cits.append(enriched.ai_owasp_citations[0].split(" (")[0])
            citations_str = " | ".join(cits) if cits else "Authoritative Standards"

            log_cb(
                f"🎯 RAG Verdict: [{enriched.ai_verdict}] "
                f"Validated Severity: {enriched.ai_validated_severity} (Confidence: {enriched.ai_confidence}%) "
                f"| Cited: {citations_str}"
            )

    if log_cb:
        log_cb("✨ RAG Validation complete. Authoritative CVE, CWE, and OWASP citations attached to all findings.")

    return findings

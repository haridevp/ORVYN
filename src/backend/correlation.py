"""Result Correlation Engine (Module 2).

Groups findings reported by different scanners that describe the same
underlying vulnerability on the same target, flags disagreements between
scanners (e.g. different severity ratings), and raises confidence when
multiple independent tools corroborate a finding.
"""

import re
import urllib.parse
from difflib import SequenceMatcher
from typing import Optional
from uuid import uuid4

from schemas import SEVERITY_ORDER, CorrelatedFinding, ScannerFinding, SeverityDistribution

SIMILARITY_THRESHOLD = 0.55
BASE_CONFIDENCE = 45
CONFIDENCE_PER_EXTRA_TOOL = 25
MAX_CONFIDENCE = 97


def _canonical_target(target: str) -> str:
    """Normalize target string to host[:port] so cross-scanner scheme differences match."""
    raw = (target or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urllib.parse.urlparse(raw)
        host = parsed.hostname or raw
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return f"{host}:{port}"
    host_part = raw.split("/")[0]
    return host_part


def _semantic_family(text: str) -> Optional[str]:
    """Identify canonical vulnerability concept families phrased differently across scanners."""
    low = (text or "").lower()
    if "strict-transport-security" in low or "hsts" in low:
        return "hsts_header"
    if "content-security-policy" in low or "content security policy" in low or ("csp" in low and ("missing" in low or "not set" in low or "header" in low)):
        return "csp_header"
    if "x-frame-options" in low or "anti-clickjacking" in low or "clickjacking" in low:
        return "clickjacking_xfo"
    if "x-content-type-options" in low or "mime type confusion" in low or "nosniff" in low:
        return "xcto_header"
    if "httponly" in low and "cookie" in low:
        return "cookie_httponly"
    if "samesite" in low and "cookie" in low:
        return "cookie_samesite"
    if "cross-domain misconfiguration" in low or "access-control-allow-origin" in low or "cors arbitrary origin" in low:
        return "cors_wildcard_origin"
    # Exposed endpoint route equivalence across FFuf & HexStrike MCP probes
    if any(k in low for k in ("discovered sensitive endpoint", "exposed ", "unauthenticated application", "configuration exposure", "admin endpoint", "metrics")):
        path_match = re.search(r"(/[a-z0-9._/\-]+)", low)
        if path_match:
            p = path_match.group(1).rstrip("/") or "/"
            if not p.startswith("//"):
                return f"endpoint:{p}"
    return None


def _extract_vuln_id(title: str) -> Optional[str]:
    """Extract standard CVE ID or security advisory/exploit identifier if present."""
    cve = re.search(r"\b(CVE-\d{4}-\d+)\b", title, re.IGNORECASE)
    if cve:
        return cve.group(1).upper()
    m = re.match(r"^([A-Za-z0-9\-_:]{5,64})\s*\(", title)
    if m:
        candidate = m.group(1).strip()
        if candidate.lower() not in ("exposed", "service", "missing", "security", "http", "https"):
            return candidate.upper()
    return None


def _normalize_title(title: str) -> str:
    cleaned = re.sub(r"[^a-z0-9\s]", " ", title.lower())
    return " ".join(cleaned.split())


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, _normalize_title(a), _normalize_title(b)).ratio()


def _is_same_vulnerability(a: str, b: str) -> bool:
    """Determine if two vulnerability titles describe the exact same finding."""
    id_a = _extract_vuln_id(a)
    id_b = _extract_vuln_id(b)
    # If both have explicit advisory/CVE IDs, they match if and only if the IDs match
    if id_a and id_b:
        return id_a == id_b
    if (id_a is None) != (id_b is None):
        # One has a specific advisory/CVE and the other does not -> keep distinct
        return False
    fam_a = _semantic_family(a)
    fam_b = _semantic_family(b)
    if fam_a and fam_b:
        return fam_a == fam_b
    # Neither has an advisory/CVE ID: use title similarity
    return _similarity(a, b) >= SIMILARITY_THRESHOLD


def _group_findings(findings: list[ScannerFinding]) -> list[list[ScannerFinding]]:
    groups: list[list[ScannerFinding]] = []
    for finding in findings:
        target_key = _canonical_target(finding.target)
        placed = False
        for group in groups:
            representative = group[0]
            if _canonical_target(representative.target) != target_key:
                continue
            if _is_same_vulnerability(representative.vulnerability, finding.vulnerability):
                group.append(finding)
                placed = True
                break
        if not placed:
            groups.append([finding])
    return groups


def _highest_severity(items: list[ScannerFinding]):
    return max((f.severity for f in items), key=lambda s: SEVERITY_ORDER[s])


def correlate_findings(findings: list[ScannerFinding]) -> list[CorrelatedFinding]:
    groups = _group_findings(findings)
    correlated: list[CorrelatedFinding] = []

    for group in groups:
        tools = [f.tool for f in group]
        unique_tools = sorted(set(tools), key=lambda t: t.value if hasattr(t, "value") else str(t))
        severities = {f.severity for f in group}
        conflicting = len(severities) > 1
        confidence = min(
            MAX_CONFIDENCE,
            BASE_CONFIDENCE + CONFIDENCE_PER_EXTRA_TOOL * (len(unique_tools) - 1),
        )
        representative = group[0]
        reference = next((f.reference for f in group if f.reference), None)

        correlated.append(
            CorrelatedFinding(
                correlation_id=f"corr-{uuid4().hex[:10]}",
                target=representative.target,
                vulnerability=representative.vulnerability,
                severity=_highest_severity(group),
                confidence=confidence,
                contributing_tools=unique_tools,
                conflicting_severity=conflicting,
                description=representative.description,
                evidence=[f.evidence for f in group if f.evidence],
                reference=reference,
                source_finding_ids=[f.id for f in group],
            )
        )

    correlated.sort(key=lambda c: SEVERITY_ORDER[c.severity], reverse=True)
    return correlated


def duplicate_group_count(correlated: list[CorrelatedFinding]) -> int:
    return sum(1 for c in correlated if len(c.contributing_tools) > 1)


def severity_distribution(findings: list[ScannerFinding]) -> SeverityDistribution:
    dist = SeverityDistribution()
    for f in findings:
        setattr(dist, f.severity.value, getattr(dist, f.severity.value) + 1)
    return dist

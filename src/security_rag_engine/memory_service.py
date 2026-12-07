import hashlib
import re
from typing import Dict, List, Optional, Tuple
import urllib.parse
from sqlalchemy.orm import Session
from models_db import Target, ScanRun, VulnerabilityFinding
from schemas import ScannerFinding, ScanRunRecord, ScanSummary, FindingSummary, DeltaReport


def normalize_evidence(evidence: Optional[str]) -> str:
    if not evidence:
        return ""
    # Strip whitespaces and normalize for deterministic fingerprinting
    return re.sub(r'\s+', '', evidence).lower()


def compute_evidence_hash(evidence: Optional[str]) -> str:
    norm = normalize_evidence(evidence)
    return hashlib.sha256(norm.encode('utf-8')).hexdigest()


def extract_canonical_tuple(
    target: str,
    vulnerability_title: str,
    evidence: Optional[str] = None,
    reference: Optional[str] = None,
) -> Tuple[str, str, str, str, str]:
    """Compute canonical <Host, Port, Path, CWE, Param> vulnerability tuple."""
    raw_target = (target or "").strip()
    target_for_parse = raw_target if raw_target.startswith(("http://", "https://")) else f"http://{raw_target}"
    parsed_t = urllib.parse.urlparse(target_for_parse)
    host = (parsed_t.hostname or raw_target.split("/")[0].split(":")[0]).lower()
    if parsed_t.port:
        port = str(parsed_t.port)
    elif raw_target.startswith("https://"):
        port = "443"
    else:
        port = "80"

    path = (parsed_t.path or "/").rstrip("/") or "/"
    param_keys: set[str] = set(urllib.parse.parse_qs(parsed_t.query).keys())

    # Inspect evidence for explicit endpoint URLs or query parameters
    if evidence:
        url_match = re.search(r"https?://[^\s|\"'<>]+", evidence)
        if url_match:
            parsed_ev = urllib.parse.urlparse(url_match.group(0))
            if parsed_ev.path:
                path = parsed_ev.path.rstrip("/") or "/"
            if parsed_ev.port:
                port = str(parsed_ev.port)
            param_keys.update(urllib.parse.parse_qs(parsed_ev.query).keys())
        else:
            path_match = re.search(r"(?:^|[\s:])(/[a-zA-Z0-9._\-/%?=&]+)", evidence)
            if path_match:
                parsed_ev = urllib.parse.urlparse(path_match.group(1))
                if parsed_ev.path:
                    path = parsed_ev.path.rstrip("/") or "/"
                param_keys.update(urllib.parse.parse_qs(parsed_ev.query).keys())
        port_match = re.search(r"(?:port[:=\s]+|/)(\d{2,5})", evidence, re.I)
        if port_match and port == "80":
            port = port_match.group(1)

    path = path.lower()
    cwe_match = re.search(r"(CWE-\d+)", f"{reference or ''} {vulnerability_title}", re.I)
    if cwe_match:
        cwe = cwe_match.group(1).upper()
    else:
        cwe = re.sub(r"[^a-z0-9]+", "-", (vulnerability_title or "unknown").lower()).strip("-")[:48]

    param = ",".join(sorted(param_keys)) if param_keys else "-"
    return (host, port, path, cwe, param)


def compute_canonical_signature(
    target: str,
    vulnerability_title: str,
    evidence: Optional[str] = None,
    reference: Optional[str] = None,
) -> str:
    tup = extract_canonical_tuple(target, vulnerability_title, evidence, reference)
    return "|".join(tup)


def compute_canonical_hash(
    target: str,
    vulnerability_title: str,
    evidence: Optional[str] = None,
    reference: Optional[str] = None,
) -> str:
    sig = compute_canonical_signature(target, vulnerability_title, evidence, reference)
    return hashlib.sha256(sig.encode("utf-8")).hexdigest()


def compute_fingerprint(target: str, tool: str, vulnerability_title: str, evidence: Optional[str]) -> str:
    norm_evidence = normalize_evidence(evidence)
    raw = f"{target}|{tool}|{vulnerability_title}|{norm_evidence}"
    return hashlib.sha256(raw.encode('utf-8')).hexdigest()


class MemoryService:
    def __init__(self, db: Session):
        self.db = db

    def get_or_create_target(self, name: str) -> Target:
        target = self.db.query(Target).filter(Target.name == name).first()
        if not target:
            target = Target(name=name)
            self.db.add(target)
            self.db.commit()
            self.db.refresh(target)
        return target

    def _prior_state_index(self, target_id: int, before_run_id: int) -> Dict[str, VulnerabilityFinding]:
        """Return the latest historical finding record per fingerprint prior to `before_run_id`."""
        prior_runs = (
            self.db.query(ScanRun)
            .filter(ScanRun.target_id == target_id, ScanRun.id < before_run_id)
            .order_by(ScanRun.id.asc())
            .all()
        )
        latest_by_fp: Dict[str, VulnerabilityFinding] = {}
        for run in prior_runs:
            for f in run.findings:
                latest_by_fp[f.fingerprint] = f
        return latest_by_fp

    def record_scan(self, record: ScanRunRecord) -> ScanRun:
        target = self.get_or_create_target(record.target)

        scan_run = ScanRun(
            scan_id=record.scan_id,
            target_id=target.id,
            scanner_tools_used=record.scanner_tools_used
        )
        self.db.add(scan_run)
        self.db.commit()
        self.db.refresh(scan_run)

        latest_by_fp = self._prior_state_index(target.id, scan_run.id)
        confirmed_resolved = set(getattr(record, "confirmed_resolved_fingerprints", []) or [])

        finding_models = []
        curr_fingerprints = set()
        seen_in_batch = set()

        for finding in record.findings:
            fp = compute_fingerprint(record.target, finding.tool, finding.vulnerability, finding.evidence)
            if fp in seen_in_batch:
                continue
            seen_in_batch.add(fp)
            curr_fingerprints.add(fp)

            canon_sig = compute_canonical_signature(
                record.target, finding.vulnerability, finding.evidence, finding.reference
            )
            ev_hash = compute_evidence_hash(finding.evidence)

            if fp not in latest_by_fp:
                status = "New"
            elif latest_by_fp[fp].status in ("Not Observed", "Resolved"):
                status = "Recurring"
            else:
                status = "Persistent"

            fm = VulnerabilityFinding(
                scan_run_id=scan_run.id,
                fingerprint=fp,
                canonical_signature=canon_sig,
                evidence_hash=ev_hash,
                tool=finding.tool,
                vulnerability_title=finding.vulnerability,
                severity=finding.severity,
                description=finding.description,
                evidence=finding.evidence,
                reference=finding.reference,
                status=status
            )
            finding_models.append(fm)

        # Prior active findings absent from current observation transition to Not Observed
        # (only transitioning directly to Resolved when explicit retest confirmation exists)
        for fp, prev_f in latest_by_fp.items():
            if prev_f.status != "Resolved" and fp not in curr_fingerprints:
                next_status = "Resolved" if fp in confirmed_resolved else "Not Observed"
                abs_fm = VulnerabilityFinding(
                    scan_run_id=scan_run.id,
                    fingerprint=prev_f.fingerprint,
                    canonical_signature=prev_f.canonical_signature,
                    evidence_hash=prev_f.evidence_hash,
                    tool=prev_f.tool,
                    vulnerability_title=prev_f.vulnerability_title,
                    severity=prev_f.severity,
                    description=prev_f.description,
                    evidence=prev_f.evidence,
                    reference=prev_f.reference,
                    status=next_status,
                )
                finding_models.append(abs_fm)

        self.db.add_all(finding_models)
        self.db.commit()
        self.db.refresh(scan_run)
        return scan_run

    def verify_resolved(
        self,
        target_name: str,
        fingerprint: str,
        retest_observed: bool,
        scan_id: Optional[str] = None,
    ) -> str:
        """Confirm remediation via targeted retest before marking Resolved, or re-open as Persistent/Recurring."""
        target = self.db.query(Target).filter(Target.name == target_name).first()
        if not target:
            raise ValueError(f"Target '{target_name}' not found")

        q = (
            self.db.query(VulnerabilityFinding)
            .join(ScanRun, VulnerabilityFinding.scan_run_id == ScanRun.id)
            .filter(ScanRun.target_id == target.id, VulnerabilityFinding.fingerprint == fingerprint)
        )
        if scan_id:
            q = q.filter(ScanRun.scan_id == scan_id)
        latest = q.order_by(ScanRun.id.desc(), VulnerabilityFinding.id.desc()).first()
        if not latest:
            raise ValueError(f"Finding '{fingerprint}' not found for target '{target_name}'")

        if not retest_observed:
            latest.status = "Resolved"
        else:
            latest.status = "Recurring" if latest.status in ("Not Observed", "Resolved") else "Persistent"
        self.db.commit()
        return latest.status

    def get_timeline(self, target_name: str) -> List[ScanSummary]:
        target = self.db.query(Target).filter(Target.name == target_name).first()
        if not target:
            return []

        timeline = []
        for run in sorted(target.scan_runs, key=lambda x: x.timestamp, reverse=True):
            summary = ScanSummary(
                scan_id=run.scan_id,
                timestamp=run.timestamp.isoformat(),
                scanner_tools_used=run.scanner_tools_used,
                total_findings=len(run.findings),
                findings_summary=[
                    FindingSummary(
                        vulnerability_title=f.vulnerability_title,
                        severity=f.severity,
                        status=f.status,
                        canonical_signature=f.canonical_signature,
                        evidence_hash=f.evidence_hash,
                    )
                    for f in run.findings
                ]
            )
            timeline.append(summary)
        return timeline

    def compare_scans(self, prev_scan_id: str, current_scan_id: str) -> DeltaReport:
        prev_run = self.db.query(ScanRun).filter(ScanRun.scan_id == prev_scan_id).first()
        curr_run = self.db.query(ScanRun).filter(ScanRun.scan_id == current_scan_id).first()

        if not prev_run or not curr_run:
            raise ValueError("Scan run not found")

        target = curr_run.target.name

        prev_active = {
            f.fingerprint: f
            for f in prev_run.findings
            if f.status not in ("Resolved", "Not Observed")
        }
        curr_observed = {
            f.fingerprint: f
            for f in curr_run.findings
            if f.status not in ("Resolved", "Not Observed")
        }
        curr_not_observed = {
            f.fingerprint: f
            for f in curr_run.findings
            if f.status == "Not Observed"
        }
        curr_resolved = {
            f.fingerprint: f
            for f in curr_run.findings
            if f.status == "Resolved"
        }

        new_fps = [fp for fp, f in curr_observed.items() if f.status == "New" or fp not in prev_active and f.status != "Recurring"]
        recurring_fps = [fp for fp, f in curr_observed.items() if f.status == "Recurring"]
        persistent_fps = [fp for fp, f in curr_observed.items() if fp not in new_fps and fp not in recurring_fps]

        def to_scanner_finding(f):
            return ScannerFinding(
                tool=f.tool,
                target=target,
                vulnerability=f.vulnerability_title,
                severity=f.severity,
                description=f.description,
                evidence=f.evidence,
                reference=f.reference
            )

        new_list = [to_scanner_finding(curr_observed[fp]) for fp in new_fps]
        persistent_list = [to_scanner_finding(curr_observed[fp]) for fp in persistent_fps]
        not_observed_list = [to_scanner_finding(f) for f in curr_not_observed.values()]
        resolved_list = [to_scanner_finding(f) for f in curr_resolved.values()]
        recurring_list = [to_scanner_finding(curr_observed[fp]) for fp in recurring_fps]

        summary = {
            "new": len(new_list),
            "persistent": len(persistent_list),
            "not_observed": len(not_observed_list),
            "resolved": len(resolved_list),
            "recurring": len(recurring_list),
        }

        return DeltaReport(
            target=target,
            previous_scan_id=prev_scan_id,
            current_scan_id=current_scan_id,
            new_findings=new_list,
            persistent_findings=persistent_list,
            resolved_findings=resolved_list,
            not_observed_findings=not_observed_list,
            recurring_findings=recurring_list,
            summary=summary
        )

    def diff_last_two_scans(self, target_name: str) -> DeltaReport:
        target = self.db.query(Target).filter(Target.name == target_name).first()
        if not target or len(target.scan_runs) < 2:
            raise ValueError("Not enough scans to diff")

        runs = sorted(target.scan_runs, key=lambda x: x.timestamp, reverse=True)
        return self.compare_scans(runs[1].scan_id, runs[0].scan_id)

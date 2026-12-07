"""Scan job management: launches scanners concurrently, tracks per-scanner
status, captures live verbose logs, stores results, and never lets one
scanner's failure sink the job.
"""

import asyncio
from datetime import datetime, timezone
import os
import re
from uuid import uuid4


def _ensure_loopback_no_proxy() -> None:
    """Keep localhost/127.0.0.1 scanner and Ollama calls off external HTTP proxies."""
    loopback_hosts = ("127.0.0.1", "localhost", "::1")
    for key in ("NO_PROXY", "no_proxy"):
        existing = [h.strip() for h in os.environ.get(key, "").split(",") if h.strip()]
        for host in loopback_hosts:
            if host not in existing:
                existing.append(host)
        os.environ[key] = ",".join(existing)


_ensure_loopback_no_proxy()

from typing import Optional


def _finalize_tools(job: "ScanJob", tools: list, reason: str) -> None:
    """Mark any tools still in queued/running state as cancelled after a phase ends."""
    for tool in tools:
        p = job.scanner_progress.get(tool)
        if p and p.status in (ScannerRunState.queued, ScannerRunState.running):
            p.status = ScannerRunState.cancelled
            p.error = reason
            if not p.finished_at:
                from schemas import now_iso as _now
                p.finished_at = _now()

from correlation import correlate_findings, duplicate_group_count, severity_distribution
from scanners import REGISTRY
from schemas import (
    CorrelatedFinding,
    ScannerFinding,
    ScannerName,
    ScannerProgress,
    ScannerRunState,
    ScanResultsResponse,
    ScanStartRequest,
    ScanStatusResponse,
    Severity,
    now_iso,
)

try:
    from storage import scan_storage
except ImportError:
    from .storage import scan_storage


def is_item_in_scope(item_target: str, in_scope: list[str], out_of_scope: list[str]) -> bool:
    """Verify whether a finding target/evidence complies with configured scope boundaries."""
    if not item_target:
        return True

    lowered = item_target.lower()

    # 1. Deny-list check: out_of_scope exclusions take absolute priority
    for rule in out_of_scope:
        rule_clean = rule.strip().lower().lstrip("*.")
        if rule_clean and rule_clean in lowered:
            return False

    # 2. Allow-list check: if in_scope rules are defined, target must match at least one
    if not in_scope or any(r.strip() in ("*", "*.*") for r in in_scope):
        return True

    for rule in in_scope:
        rule_clean = rule.strip().lower()
        if not rule_clean or rule_clean == "*":
            return True
        if rule_clean.startswith("*."):
            domain_part = rule_clean[2:]
            if domain_part in lowered:
                return True
        elif rule_clean in lowered:
            return True

    # If the item doesn't contain a foreign domain string (e.g. just path or local evidence), allow it
    if not any("." in token or ":" in token for token in lowered.split() if len(token) > 3):
        return True

    return False


class ScanJob:
    def __init__(self, scan_id: str, request: ScanStartRequest):
        self.scan_id = scan_id
        self.target = request.target
        norm_profile = (
            "recon"
            if request.profile in ("fast", "recon", "server")
            else ("unlimited" if request.profile == "unlimited" else ("full" if request.profile in ("deep", "full") else request.profile))
        )
        self.profile = norm_profile
        self.template_id = request.template
        self.template_name: Optional[str] = None
        self.requested_by: str = getattr(request, "requested_by", "admin") or "admin"
        self.enable_secondary_tools: Optional[bool] = getattr(request, "enable_secondary_tools", None)
        # Default in_scope to wildcard domain if not specified: e.g. *.target.com
        target_domain = request.target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
        self.in_scope = request.in_scope if request.in_scope else [f"*.{target_domain}", request.target, target_domain]
        if target_domain in ("localhost", "127.0.0.1", "0.0.0.0"):
            self.in_scope.extend(["localhost", "127.0.0.1", "0.0.0.0"])
        self.out_of_scope = request.out_of_scope if request.out_of_scope else []
        self.created_at = now_iso()
        self.updated_at = self.created_at
        self.start_epoch = datetime.now(timezone.utc).timestamp()
        self.scanner_progress: dict[ScannerName, ScannerProgress] = {
            tool: ScannerProgress(tool=tool, status=ScannerRunState.queued)
            for tool in request.scanners
        }
        self.findings: list[ScannerFinding] = []
        self.logs: list[str] = []
        self.is_cancelled: bool = False
        self._tasks: list[asyncio.Task] = []
        self._correlated_cache: Optional[list[CorrelatedFinding]] = None
        self._pre_filter_findings: list[CorrelatedFinding] = []
        self._filtered_false_positives: list[CorrelatedFinding] = []
        self._before_severity_distribution: Optional[SeverityDistribution] = None
        self._after_severity_distribution: Optional[SeverityDistribution] = None

        # Autonomous Multi-Phase Pipeline attributes
        self.current_phase: str = "initial_scanning"
        self.llm_decision: Optional[dict] = None
        self.rag_comparison_summary: Optional[dict] = None
        self.mcp_executions: list[dict] = []
        self.lifecycle_summary: Optional[dict] = None

    def get_correlated_findings(self) -> list[CorrelatedFinding]:
        if self._correlated_cache is not None:
            return self._correlated_cache
        return correlate_findings(self.findings)

    def add_log(self, tool: ScannerName | str, message: str) -> None:
        tool_name = tool.value if hasattr(tool, "value") else str(tool)
        timestamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self.logs.append(f"[{timestamp}] [{tool_name}] {message}")
        self.updated_at = now_iso()

    @property
    def elapsed_seconds(self) -> int:
        return max(0, int(datetime.now(timezone.utc).timestamp() - self.start_epoch))

    @property
    def expected_duration(self) -> int:
        num_scanners = max(1, len(self.scanner_progress))
        base = {"recon": 20, "web": 45, "full": 120, "deep": 360, "unlimited": 600}.get(self.profile, 45)
        if num_scanners == 1:
            base = int(base * 0.6)
        elif num_scanners == 2:
            base = int(base * 0.85)
        return max(10, base)

    @property
    def progress_percentage(self) -> int:
        status = self.overall_status
        if status in ("completed", "error", "cancelled"):
            return 100

        phase = getattr(self, "current_phase", "initial_scanning")
        total_scanners = max(1, len(self.scanner_progress))
        completed_count = sum(
            1 for p in self.scanner_progress.values()
            if p.status in (ScannerRunState.completed, ScannerRunState.error)
        )
        if phase == "initial_scanning":
            ratio = completed_count / total_scanners
            return min(45, 10 + int(ratio * 35))
        elif phase == "llm_template_selection":
            return 52
        elif phase == "targeted_tool_execution":
            ratio = completed_count / total_scanners
            return min(82, 58 + int(ratio * 24))
        elif phase == "rag_triage":
            return 92
        elif phase == "completed":
            return 100

        return 50

    @property
    def estimated_time_remaining(self) -> int | None:
        if self.overall_status in ("completed", "error", "cancelled"):
            return 0
        if self.profile == "unlimited":
            return None

        total = len(self.scanner_progress)
        if total == 0:
            return 0

        completed = sum(
            1 for p in self.scanner_progress.values()
            if p.status in (ScannerRunState.completed, ScannerRunState.error, ScannerRunState.cancelled)
        )
        if completed == total:
            return 0

        remaining = self.expected_duration - self.elapsed_seconds
        if remaining > 0:
            return max(1, remaining)

        # Monotonic, graceful tail while scanners finalize without jumping
        overtime = self.elapsed_seconds - self.expected_duration
        if overtime < 4:
            return 3
        elif overtime < 8:
            return 2
        return 1

    @property
    def overall_status(self) -> str:
        if self.is_cancelled:
            return "cancelled"
        phase = getattr(self, "current_phase", None)
        if phase in ("completed", "failed"):
            terminal = {ScannerRunState.completed, ScannerRunState.error, ScannerRunState.cancelled}
            states = [p.status for p in self.scanner_progress.values()]
            if all(s in terminal for s in states):
                return "error" if all(s in (ScannerRunState.error, ScannerRunState.cancelled) for s in states) else "completed"
            return "completed"
        if phase in ("llm_template_selection", "targeted_tool_execution", "rag_triage"):
            return "running"
        states = [p.status for p in self.scanner_progress.values()]
        if any(s in (ScannerRunState.error, ScannerRunState.cancelled) for s in states) and all(
            s in (ScannerRunState.completed, ScannerRunState.error, ScannerRunState.cancelled) for s in states
        ):
            return "error" if all(s in (ScannerRunState.error, ScannerRunState.cancelled) for s in states) else "completed"
        if all(s == ScannerRunState.completed for s in states):
            return "completed"
        if any(s == ScannerRunState.running for s in states):
            return "running"
        return "queued"

    def to_status_response(self) -> ScanStatusResponse:
        correlated = self._correlated_cache if self._correlated_cache is not None else correlate_findings(self.findings)
        pre_count = len(self._pre_filter_findings) if self._pre_filter_findings else len(correlated)
        fp_count = len(self._filtered_false_positives)
        after_count = len(correlated)
        return ScanStatusResponse(
            scan_id=self.scan_id,
            target=self.target,
            profile=self.profile,
            template_id=self.template_id,
            template_name=self.template_name,
            overall_status=self.overall_status,
            current_phase=self.current_phase,
            llm_decision=self.llm_decision,
            rag_comparison_summary=self.rag_comparison_summary,
            progress_pct=self.progress_percentage,
            eta_seconds=self.estimated_time_remaining,
            elapsed_seconds=self.elapsed_seconds,
            scanners=[s.model_dump() if hasattr(s, "model_dump") else s for s in self.scanner_progress.values()],
            live_findings=[f.model_dump() if hasattr(f, "model_dump") else f for f in self.findings],
            findings_count=len(self.findings),
            correlated_count=after_count,
            before_fp_count=pre_count,
            after_fp_count=after_count,
            filtered_false_positives_count=fp_count,
            duplicate_groups=duplicate_group_count(correlated),
            mcp_executions=list(self.mcp_executions),
            severity_distribution=(
                severity_distribution(self.findings).model_dump()
                if hasattr(severity_distribution(self.findings), "model_dump")
                else severity_distribution(self.findings)
            ),
            in_scope=list(self.in_scope),
            out_of_scope=list(self.out_of_scope),
            logs=list(self.logs),
            created_at=self.created_at,
            updated_at=self.updated_at,
        )

    def to_results_response(self) -> ScanResultsResponse:
        correlated = self._correlated_cache if self._correlated_cache is not None else correlate_findings(self.findings)
        pre_filter = self._pre_filter_findings if self._pre_filter_findings else correlated
        raw_dist = severity_distribution(self.findings)
        before_dist = self._before_severity_distribution or raw_dist
        after_dist = self._after_severity_distribution or raw_dist
        return ScanResultsResponse(
            scan_id=self.scan_id,
            target=self.target,
            profile=self.profile,
            template_id=self.template_id,
            template_name=self.template_name,
            overall_status=self.overall_status,
            current_phase=self.current_phase,
            llm_decision=self.llm_decision,
            rag_comparison_summary=self.rag_comparison_summary,
            raw_findings=[f.model_dump() if hasattr(f, "model_dump") else f for f in self.findings],
            correlated_findings=[c.model_dump() if hasattr(c, "model_dump") else c for c in correlated],
            pre_filter_findings=[c.model_dump() if hasattr(c, "model_dump") else c for c in pre_filter],
            filtered_false_positives=[c.model_dump() if hasattr(c, "model_dump") else c for c in self._filtered_false_positives],
            severity_distribution=raw_dist.model_dump() if hasattr(raw_dist, "model_dump") else raw_dist,
            before_severity_distribution=before_dist.model_dump() if hasattr(before_dist, "model_dump") else before_dist,
            after_severity_distribution=after_dist.model_dump() if hasattr(after_dist, "model_dump") else after_dist,
            duplicate_groups=duplicate_group_count(correlated),
            mcp_executions=list(self.mcp_executions),
            lifecycle_summary=self.lifecycle_summary,
            in_scope=list(self.in_scope),
            out_of_scope=list(self.out_of_scope),
            logs=list(self.logs),
        )


def identify_secondary_tools_from_findings(findings: list[ScannerFinding], target: str) -> list[tuple[ScannerName, str]]:
    """Analyze initial scanner results and select secondary security tools to hunt for and verify real vulnerabilities."""
    candidates: list[tuple[ScannerName, str]] = []

    # 1. SQLMap: Triggered if any finding exhibits SQL injection / database error signatures
    has_sqli = any(
        any(k in f.vulnerability.lower() or k in (f.description or "").lower() or k in (f.evidence or "").lower()
            for k in ("sql", "sqli", "syntax error", "database error", "mysql", "postgres", "sqlite", "oracle"))
        for f in findings
    )
    if has_sqli:
        candidates.append((
            ScannerName.sqlmap,
            "Detected SQL injection / database parameter signatures in scanner output; triggering SQLMap parameter verification to identify real database vulnerabilities."
        ))

    # 2. Ffuf: Triggered if sensitive files, hidden directories, 403 Forbidden, or API endpoints are found
    has_fuzz_target = any(
        any(k in f.vulnerability.lower() or k in (f.description or "").lower() or k in (f.evidence or "").lower()
            for k in ("directory", "traversal", "403", "forbidden", "path", "sensitive", "backup", ".env", ".git", "admin", "api", "endpoint", "actuator", "swagger"))
        for f in findings
    )
    if has_fuzz_target:
        candidates.append((
            ScannerName.ffuf,
            "Identified hidden directory/sensitive endpoint indicators; triggering Ffuf high-speed fuzzing to uncover exposed configuration files, .env leaks, and administrative consoles."
        ))

    # 3. SSLyze: Triggered if HTTPS, port 443, or cryptographic issues are noted
    has_ssl = (
        target.startswith("https://")
        or any(
            any(k in f.vulnerability.lower() or k in (f.description or "").lower() or k in (f.evidence or "").lower()
                for k in ("tls", "ssl", "cipher", "certificate", "443", "heartbleed", "poodle"))
            for f in findings
        )
    )
    if has_ssl:
        candidates.append((
            ScannerName.sslyze,
            "Discovered active SSL/TLS perimeter service; triggering SSLyze cryptographic audit to test for deprecated protocols (TLS 1.0/1.1), weak ciphers, and certificate flaws."
        ))

    # 4. Wapiti: Triggered if XSS, CSRF, or web form handling vulnerabilities are identified
    has_wapiti_target = any(
        any(k in f.vulnerability.lower() or k in (f.description or "").lower() or k in (f.evidence or "").lower()
            for k in ("xss", "cross-site", "csrf", "form", "upload", "ssrf"))
        for f in findings
    )
    if has_wapiti_target:
        candidates.append((
            ScannerName.wapiti,
            "Discovered web application input reflection or form handling; triggering Wapiti deep parameter auditing to verify XSS and parameter-based vulnerabilities."
        ))

    # 5. Nuclei: Triggered if web technologies / frameworks are discovered
    has_tech_framework = any(
        any(k in (f.description or "").lower() or k in f.vulnerability.lower()
            for k in ("wordpress", "drupal", "joomla", "django", "laravel", "spring", "apache", "nginx", "php", "jenkins", "express"))
        for f in findings
    )
    if has_tech_framework:
        candidates.append((
            ScannerName.nuclei,
            "Detected specific web framework / CMS technology stack; triggering Nuclei targeted CVE templates to uncover known published vulnerabilities."
        ))

    return candidates


class JobManager:
    def __init__(self):
        self._jobs: dict[str, ScanJob] = {}

    async def start_scan(self, request: ScanStartRequest) -> ScanJob:
        # If a template is specified (and not 'auto'), apply its scanners and profile
        applied_template = None
        is_auto = request.template == "auto" or request.template is None or request.template == ""

        if request.template and request.template != "auto":
            try:
                from templates.registry import template_registry
                applied_template = template_registry.get_template(request.template)
            except Exception:
                pass

        scan_id = f"scan-{uuid4().hex[:12]}"
        job = ScanJob(scan_id, request)
        if applied_template:
            job.template_id = applied_template.id
            job.template_name = applied_template.name
        elif is_auto:
            job.template_id = "auto"
            job.template_name = "🤖 AI Autonomous Mode"

        self._jobs[scan_id] = job
        scope_summary = f"In-Scope: [{', '.join(job.in_scope)}] | Out-of-Scope: [{', '.join(job.out_of_scope) if job.out_of_scope else 'None'}]"
        
        template_msg = f" [Template: {applied_template.name} ({applied_template.badge})]" if applied_template else (" [Mode: 🤖 AI Autonomous]" if is_auto else "")
        job.add_log("system", f"Job {scan_id} queued for target {request.target} (profile: {request.profile}){template_msg}. {scope_summary}")
        
        if applied_template:
            job.add_log("template", f"Applied vulnerability template '{applied_template.name}'. Focused on: {', '.join(applied_template.vulnerability_focus[:3])}")
        elif is_auto:
            job.add_log("ai-orchestrator", "🤖 AI Autonomous Mode active: Running Phase 1 Recon to inspect perimeter and select optimal vulnerability template...")

        # Persist initial job record immediately
        try:
            scan_storage.save_job(job)
        except Exception:
            pass

        async def _run_autonomous_pipeline_inner():
            # =========================================================================
            # PHASE 1: INITIAL SCANNING & RECONNAISSANCE
            # =========================================================================
            job.current_phase = "initial_scanning"
            job.add_log("pipeline", "🚀 [PHASE 1: INITIAL SCANNING] Running perimeter reconnaissance & fingerprinting engines (Nmap, WhatWeb, SSLyze, Nikto, ZAP)...")

            recon_tools = {ScannerName.nmap, ScannerName.whatweb, ScannerName.sslyze, ScannerName.nikto, ScannerName.zap}
            phase1_tools = [tool for tool in request.scanners if tool in recon_tools]
            if not phase1_tools:
                phase1_tools = list(request.scanners)

            phase1_tasks = [asyncio.create_task(self._run_scanner(job, tool)) for tool in phase1_tools]
            job._tasks.extend(phase1_tasks)
            phase1_timeout = (
                90.0
                if job.profile == "recon"
                else (900.0 if job.profile == "unlimited" else (360.0 if job.profile == "full" else 180.0))
            )
            try:
                await asyncio.wait_for(asyncio.gather(*phase1_tasks, return_exceptions=True), timeout=phase1_timeout)
            except asyncio.TimeoutError:
                job.add_log("pipeline", f"⏱️ [PHASE 1 TIMEOUT] Perimeter scan reached {int(phase1_timeout)}s timeout guard; proceeding to analysis.")
            # Mark any Phase 1 tools that didn't finish (queued/running) as cancelled
            _finalize_tools(job, phase1_tools, f"Phase 1 timeout after {int(phase1_timeout)}s")
            job.add_log("pipeline", f"✅ [PHASE 1 COMPLETE] Perimeter reconnaissance completed with {len(job.findings)} initial finding(s).")

            if job.is_cancelled:
                return

            # =========================================================================
            # PHASE 2: VALIDATING RESULTS WITH LLM TO SELECT TEMPLATE & TOOLS
            # =========================================================================
            job.current_phase = "llm_template_selection"
            job.add_log("ai-orchestrator", "🧠 [PHASE 2: LLM RECON VALIDATION] Analyzing reconnaissance data with Qwen 2.5 to select targeted assessment template & tools...")

            tech_list = []
            open_ports = []
            server_banner = None
            for f in job.findings:
                if f.tool == ScannerName.whatweb:
                    tech_list.append(f.description)
                    if any(srv in f.vulnerability for srv in ("Apache", "Nginx", "Express", "Tomcat", "Jetty", "PHP")):
                        server_banner = f.vulnerability
                elif f.tool == ScannerName.nmap:
                    if "port" in f.vulnerability.lower() or "service" in f.vulnerability.lower():
                        tech_list.append(f.vulnerability)
                        m = re.search(r"port\s+(\d+)", f.vulnerability, re.I)
                        if m:
                            try:
                                open_ports.append(int(m.group(1)))
                            except Exception:
                                pass
                elif f.tool == ScannerName.nikto:
                    if "server:" in f.description.lower():
                        server_banner = f.description

            try:
                from ai_orchestrator import select_template_with_llm
                from templates.registry import template_registry
            except ImportError:
                from .ai_orchestrator import select_template_with_llm
                from .templates.registry import template_registry

            explicit_tmpl = None
            if request.template and request.template != "auto":
                explicit_tmpl = template_registry.get_template(request.template)

            if explicit_tmpl is not None:
                from schemas import TemplateSelectionDecision
                decision = TemplateSelectionDecision(
                    selected_template_id=explicit_tmpl.id,
                    template_name=explicit_tmpl.name,
                    confidence=100,
                    reasoning=f"Explicit user-selected assessment template '{explicit_tmpl.name}' validated against recon profile.",
                    recommended_nuclei_tags=explicit_tmpl.nuclei_tags,
                    is_llm_decided=False,
                )
            else:
                try:
                    decision = await asyncio.wait_for(
                        select_template_with_llm(job.target, tech_list, open_ports, server_banner, timeout_sec=28.0),
                        timeout=30.0,
                    )
                except Exception as e:
                    job.add_log("ai-orchestrator", f"ℹ️ Local LLM offline or unresponsive ({e}). Engaging autonomous heuristic decision engine...")
                    from schemas import TemplateSelectionDecision
                    fallback = template_registry.recommend_template_for_tech(tech_list, open_ports)
                    decision = TemplateSelectionDecision(
                        selected_template_id=fallback.id,
                        template_name=fallback.name,
                        confidence=82,
                        reasoning=f"Autonomous rule-engine selection based on reconnaissance profile ({', '.join(tech_list[:4]) if tech_list else 'general perimeter'})",
                        recommended_nuclei_tags=fallback.nuclei_tags,
                        is_llm_decided=False,
                    )

            job.template_id = decision.selected_template_id
            job.template_name = decision.template_name

            chosen_tmpl = template_registry.get_template(decision.selected_template_id)
            recommended_tools_list = list(chosen_tmpl.scanners) if chosen_tmpl else [ScannerName.nuclei, ScannerName.wapiti]
            recommended_mcp_tools = list(getattr(chosen_tmpl, "mcp_tools", []) or [])

            job.llm_decision = {
                "selected_template_id": decision.selected_template_id,
                "template_name": decision.template_name,
                "confidence": decision.confidence,
                "reasoning": decision.reasoning,
                "recommended_nuclei_tags": decision.recommended_nuclei_tags,
                "recommended_tools": [t.value if hasattr(t, "value") else str(t) for t in recommended_tools_list],
                "recommended_mcp_tools": recommended_mcp_tools,
                "is_llm_decided": decision.is_llm_decided,
                "model_name": "qwen2.5:7b (Ollama)" if decision.is_llm_decided else (
                    "User Selected Template" if explicit_tmpl is not None else "Heuristic Rule-Engine"
                ),
            }
            job.add_log("ai-orchestrator", f"🎯 Template Decision ({decision.confidence}% confidence): Selected '{decision.template_name}'")
            job.add_log("ai-orchestrator", f"💡 Rationale: {decision.reasoning}")
            job.add_log("ai-orchestrator", f"🏷️ Selected Nuclei Tags: {', '.join(decision.recommended_nuclei_tags)}")
            if recommended_mcp_tools:
                job.add_log("ai-orchestrator", f"🔌 Bound HexStrike MCP Probes: {', '.join(recommended_mcp_tools)}")
            job.updated_at = now_iso()

            if job.is_cancelled:
                return

            # =========================================================================
            # PHASE 3: RUNNING MCP & TARGETED TOOLS WITH TEMPLATE SELECTION
            # =========================================================================
            job.current_phase = "targeted_tool_execution"
            job.add_log("pipeline", "⚡ [PHASE 3: MCP & TARGETED TOOL EXECUTION] Running HexStrike MCP probes and template-selected vulnerability scanners...")

            # Step 3A: Execute template-bound HexStrike MCP verification & active probes
            if chosen_tmpl is not None:
                try:
                    try:
                        from mcp.runner import hexstrike_runner
                    except ImportError:
                        from .mcp.runner import hexstrike_runner

                    def mcp_log(m: str):
                        job.add_log("hexstrike-mcp", m)

                    def mcp_finding_cb(finding: ScannerFinding):
                        eval_str = f"{finding.target} {finding.evidence or ''}"
                        if is_item_in_scope(eval_str, job.in_scope, job.out_of_scope):
                            if not any(
                                existing.tool == finding.tool and existing.vulnerability == finding.vulnerability and existing.evidence == finding.evidence
                                for existing in job.findings
                            ):
                                job.findings.append(finding)

                    mcp_findings, mcp_execs = await asyncio.wait_for(
                        hexstrike_runner.execute_template_mcp_tools(
                            job.target,
                            chosen_tmpl,
                            profile=job.profile,
                            recommended_tags=decision.recommended_nuclei_tags,
                            log_cb=mcp_log,
                            finding_cb=mcp_finding_cb,
                        ),
                        timeout=60.0 if job.profile != "unlimited" else 180.0,
                    )
                    job.mcp_executions = mcp_execs
                    for mf in mcp_findings:
                        mcp_finding_cb(mf)
                except Exception as mcp_exc:
                    job.add_log("hexstrike-mcp", f"HexStrike MCP probe note: {mcp_exc}")

            # Step 3B: Assemble Phase 3 scanners using Phase 2 template recommendations + user choices
            phase3_tools = [t for t in request.scanners if t not in phase1_tools]
            if request.template and chosen_tmpl is not None:
                for tmpl_tool in recommended_tools_list:
                    if tmpl_tool not in phase1_tools and tmpl_tool not in phase3_tools:
                        phase3_tools.append(tmpl_tool)
            if (ScannerName.nuclei in request.scanners or (request.template and chosen_tmpl and ScannerName.nuclei in recommended_tools_list)) and ScannerName.nuclei not in phase3_tools:
                phase3_tools.append(ScannerName.nuclei)

            # Add any secondary tools recommended by findings only if explicitly enabled
            if getattr(job, "enable_secondary_tools", False) is True:
                secondary_candidates = identify_secondary_tools_from_findings(job.findings, job.target)
                for sec_tool, sec_reason in secondary_candidates:
                    if sec_tool not in job.scanner_progress and sec_tool not in phase3_tools:
                        phase3_tools.append(sec_tool)
                        job.add_log("ai-orchestrator", f"🔍 Dynamic Tool Selection: {sec_reason}")

            merged_nuclei_tags = list(dict.fromkeys(
                list(decision.recommended_nuclei_tags or []) + list(getattr(chosen_tmpl, "nuclei_tags", []) or [])
            ))

            phase3_tasks = []
            for tool in phase3_tools:
                if tool not in job.scanner_progress:
                    job.scanner_progress[tool] = ScannerProgress(tool=tool, status=ScannerRunState.queued)
                kwargs = {}
                if tool == ScannerName.nuclei:
                    kwargs["template_tags"] = ",".join(merged_nuclei_tags) if merged_nuclei_tags else "tech,exposure,misconfig,cve"
                t = asyncio.create_task(self._run_scanner(job, tool, **kwargs))
                job._tasks.append(t)
                phase3_tasks.append(t)

            phase3_timeout = (
                90.0
                if job.profile == "recon"
                else (1200.0 if job.profile == "unlimited" else (360.0 if job.profile == "full" else 180.0))
            )
            if phase3_tasks:
                try:
                    await asyncio.wait_for(asyncio.gather(*phase3_tasks, return_exceptions=True), timeout=phase3_timeout)
                except asyncio.TimeoutError:
                    job.add_log("pipeline", f"⏱️ [PHASE 3 TIMEOUT] Targeted execution reached {int(phase3_timeout)}s timeout guard; finalizing results.")
            # Mark any Phase 3 tools that didn't finish (queued/running) as cancelled
            _finalize_tools(job, phase3_tools, f"Phase 3 timeout after {int(phase3_timeout)}s")
            job.add_log("pipeline", f"✅ [PHASE 3 COMPLETE] MCP & targeted execution finished. Total findings identified: {len(job.findings)}.")

            if job.is_cancelled:
                return

            # =========================================================================
            # PHASE 4: COMPARING RESULT WITH RAG KNOWLEDGE BASE & FALSE-POSITIVE FILTER
            # =========================================================================
            job.current_phase = "rag_triage"
            job.add_log("ai-rag", "⚖️ [PHASE 4: RAG KNOWLEDGE BASE COMPARISON] Comparing findings against Security RAG Database & Authoritative Standards...")

            correlated = correlate_findings(job.findings)
            if correlated:
                # Attach canonical <Host, Port, Path, CWE, Param> signature to every finding
                try:
                    from rag_triage import load_security_rag_modules
                    _rag_mods = load_security_rag_modules()
                    compute_canonical_signature = _rag_mods["memory_service"].compute_canonical_signature
                except Exception:
                    compute_canonical_signature = None
                if compute_canonical_signature:
                    for cf in correlated:
                        ev_str = " | ".join(cf.evidence) if cf.evidence else None
                        cf.canonical_signature = compute_canonical_signature(
                            cf.target, cf.vulnerability, ev_str, cf.reference
                        )

                try:
                    from rag_triage import triage_all_correlated, partition_false_positives
                    def rag_log(m: str):
                        job.add_log("ai-rag", m)
                    rag_budget = 90.0 if job.profile == "recon" else (1200.0 if job.profile == "unlimited" else (480.0 if job.profile == "full" else 240.0))
                    try:
                        triaged = await asyncio.wait_for(
                            triage_all_correlated(correlated, log_cb=rag_log, time_budget_sec=rag_budget),
                            timeout=rag_budget + 30.0,
                        )
                    except asyncio.TimeoutError:
                        job.add_log("ai-rag", f"⏱️ [PHASE 4 TIMEOUT] Reached {int(rag_budget)}s RAG guard; finalizing completed verdicts & FP filter.")
                        triaged = correlated
                    retained, filtered_fps, diff_summary = partition_false_positives(triaged)
                    job._pre_filter_findings = list(triaged)
                    job._correlated_cache = retained
                    job._filtered_false_positives = filtered_fps
                    job._before_severity_distribution = diff_summary["before_dist_model"]
                    job._after_severity_distribution = diff_summary["after_dist_model"]

                    confirmed = sum(1 for f in triaged if "CONFIRMED" in str(getattr(f, "ai_verdict", "")))
                    suspected = sum(1 for f in triaged if "SUSPECTED" in str(getattr(f, "ai_verdict", "")))
                    info_count = sum(1 for f in triaged if "INFORMATIONAL" in str(getattr(f, "ai_verdict", "")))
                    fp_count = sum(1 for f in triaged if str(getattr(f, "ai_verdict", "")) == "FALSE_POSITIVE")
                    abstain_count = sum(1 for f in triaged if str(getattr(f, "ai_verdict", "")) == "INSUFFICIENT_EVIDENCE")
                    cve_total = sum(len(getattr(f, "ai_cve_citations", [])) for f in triaged)
                    cwe_total = sum(len(getattr(f, "ai_cwe_citations", [])) for f in triaged)
                    owasp_total = sum(len(getattr(f, "ai_owasp_citations", [])) for f in triaged)

                    matches = []
                    for f in triaged:
                        matches.append({
                            "vulnerability": f.vulnerability,
                            "target": f.target,
                            "original_severity": f.severity.value if hasattr(f.severity, "value") else str(f.severity),
                            "verdict": getattr(f, "ai_verdict", "CONFIRMED_VULNERABILITY"),
                            "validated_severity": getattr(f, "ai_validated_severity", f.severity.value),
                            "confidence": getattr(f, "ai_confidence", 85),
                            "cve_citations": getattr(f, "ai_cve_citations", [])[:3],
                            "cwe_citations": getattr(f, "ai_cwe_citations", [])[:2],
                            "owasp_citations": getattr(f, "ai_owasp_citations", [])[:2],
                            "reasoning": getattr(f, "ai_judge_reasoning", ""),
                            "filtered_as_fp": str(getattr(f, "ai_verdict", "")) == "FALSE_POSITIVE",
                        })

                    job.rag_comparison_summary = {
                        "total_validated": len(triaged),
                        "before_fp_count": diff_summary["before_fp_count"],
                        "after_fp_count": diff_summary["after_fp_count"],
                        "filtered_false_positives_count": diff_summary["filtered_false_positives_count"],
                        "fp_reduction_pct": diff_summary["fp_reduction_pct"],
                        "before_severity_distribution": diff_summary["before_severity_distribution"],
                        "after_severity_distribution": diff_summary["after_severity_distribution"],
                        "severity_changes": diff_summary["severity_changes"],
                        "confirmed_count": confirmed,
                        "suspected_count": suspected,
                        "informational_count": info_count,
                        "false_positive_count": fp_count,
                        "abstention_count": abstain_count,
                        "citations_count": cve_total + cwe_total + owasp_total,
                        "knowledge_base_matches": matches,
                    }
                    job.add_log(
                        "ai-rag",
                        f"📊 [RAG & FP FILTER COMPLETE] Before FP Filter: {diff_summary['before_fp_count']} -> "
                        f"After FP Filter: {diff_summary['after_fp_count']} active ({fp_count} False Positives removed, "
                        f"{abstain_count} Insufficient Evidence abstentions, {cve_total + cwe_total + owasp_total} Citations).",
                    )
                except Exception as e:
                    job.add_log("ai-rag", f"RAG comparison note: {e}")

            # =========================================================================
            # PHASE 5: RESULT FINALIZATION, SQLITE & HISTORICAL SCAN MEMORY PERSISTENCE
            # =========================================================================
            # Persist active post-FP findings into Historical Scan Memory (HSM)
            if os.environ.get("ORVYN_DISABLE_HSM_AUTO_RECORD") != "1":
                try:
                    from rag_triage import load_security_rag_modules
                    _rag_mods = load_security_rag_modules()
                    _models_db = _rag_mods["models_db"]
                    _memory_mod = _rag_mods["memory_service"]
                    _rag_schemas = _rag_mods["schemas"]

                    _HSMSessionLocal = _models_db.SessionLocal
                    _hsm_init_db = _models_db.init_db
                    _MemoryService = _memory_mod.MemoryService
                    _HSMScanRunRecord = _rag_schemas.ScanRunRecord
                    _HSMFinding = _rag_schemas.ScannerFinding

                    _hsm_init_db()
                    _db = _HSMSessionLocal()
                    try:
                        ms = _MemoryService(_db)
                        active_corr = job.get_correlated_findings()
                        hsm_findings = [
                            _HSMFinding(
                                tool=",".join(t.value if hasattr(t, "value") else str(t) for t in cf.contributing_tools),
                                target=cf.target,
                                vulnerability=cf.vulnerability,
                                severity=str(cf.ai_validated_severity or (cf.severity.value if hasattr(cf.severity, "value") else cf.severity)).capitalize(),
                                description=cf.description,
                                evidence=" | ".join(cf.evidence) if cf.evidence else None,
                                reference=cf.reference,
                                confidence=cf.confidence,
                            )
                            for cf in active_corr
                        ]
                        tools_used = ",".join(sorted({
                            t.value if hasattr(t, "value") else str(t)
                            for t in list(job.scanner_progress.keys())
                        }))
                        run_obj = ms.record_scan(_HSMScanRunRecord(
                            scan_id=job.scan_id,
                            target=job.target,
                            scanner_tools_used=tools_used,
                            findings=hsm_findings,
                        ))
                        counts = {"new": 0, "persistent": 0, "not_observed": 0, "resolved": 0, "recurring": 0}
                        for hf in run_obj.findings:
                            k = hf.status.lower().replace(" ", "_")
                            if k in counts:
                                counts[k] += 1
                        job.lifecycle_summary = counts
                        job.add_log(
                            "hsm",
                            f"🧠 [HSM RECORDED] New: {counts['new']}, Persistent: {counts['persistent']}, "
                            f"Not Observed: {counts['not_observed']}, Recurring: {counts['recurring']}, Resolved: {counts['resolved']}",
                        )
                    finally:
                        _db.close()
                except Exception as hsm_err:
                    job.add_log("hsm", f"Historical memory sync note: {hsm_err}")

            # Final sweep: mark unscheduled tools cancelled, then set completed AFTER persistence
            for p in job.scanner_progress.values():
                if p.status in (ScannerRunState.queued, ScannerRunState.running):
                    p.status = ScannerRunState.cancelled
                    p.error = "Not scheduled: pipeline completed before this tool ran"
                    if not p.finished_at:
                        p.finished_at = now_iso()

            job.updated_at = now_iso()
            job.current_phase = "completed"
            job.add_log("pipeline", "🏁 [PHASE 5: RESULTS FINALIZED] Penetration testing pipeline finished. Correlated results ready for review.")
            try:
                scan_storage.save_job(job)
            except Exception:
                pass

        async def _run_autonomous_pipeline():
            try:
                await _run_autonomous_pipeline_inner()
            except Exception as pipeline_err:
                job.current_phase = "failed"
                job.add_log("pipeline", f"❌ Pipeline exception: {type(pipeline_err).__name__}: {pipeline_err}")
                job.updated_at = now_iso()
            finally:
                # Ensure no tool is left stuck in queued/running regardless of how
                # the pipeline ended (normal, exception, or early return).
                all_tools = list(job.scanner_progress.keys())
                _finalize_tools(job, all_tools, "Pipeline ended before tool completed")
                try:
                    scan_storage.save_job(job)
                except Exception:
                    pass

        asyncio.create_task(_run_autonomous_pipeline())
        return job

    def cancel_scan(self, scan_id: str) -> bool:
        job = self.get(scan_id)
        if not job:
            return False
        job.is_cancelled = True
        job.add_log("system", "Scan cancelled by user request.")
        for task in job._tasks:
            if not task.done():
                task.cancel()
        for p in job.scanner_progress.values():
            if p.status in (ScannerRunState.queued, ScannerRunState.running):
                p.status = ScannerRunState.cancelled
                p.error = "Aborted by user request"
                p.finished_at = now_iso()
        job.updated_at = now_iso()
        try:
            scan_storage.save_job(job)
        except Exception:
            pass
        return True

    async def _run_scanner(self, job: ScanJob, tool: ScannerName, **kwargs) -> None:
        progress = job.scanner_progress[tool]
        progress.status = ScannerRunState.running
        progress.started_at = now_iso()
        job.updated_at = now_iso()

        wrapper = REGISTRY[tool]
        job.add_log(tool, f"Scanner worker started in [REAL ENGINE] mode for target: {job.target} (profile: {job.profile})")

        def log_callback(msg: str) -> None:
            job.add_log(tool, msg)

        def live_finding_callback(finding: ScannerFinding) -> None:
            eval_str = f"{finding.target} {finding.evidence or ''}"
            if is_item_in_scope(eval_str, job.in_scope, job.out_of_scope):
                # Avoid duplicates
                if not any(
                    existing.tool == finding.tool and existing.vulnerability == finding.vulnerability and existing.evidence == finding.evidence
                    for existing in job.findings
                ):
                    job.findings.append(finding)
                    progress.findings_count = len([f for f in job.findings if f.tool == tool])
                    job.updated_at = now_iso()
                    job.add_log(tool, f"🎯 Vulnerability detected live: [{finding.severity.upper()}] {finding.vulnerability}")
                    try:
                        scan_storage.save_job(job)
                    except Exception:
                        pass

        try:
            if tool == ScannerName.nuclei:
                scan_coro = wrapper.run(
                    job.target,
                    job.profile,
                    in_scope=job.in_scope,
                    out_of_scope=job.out_of_scope,
                    log_cb=log_callback,
                    finding_cb=live_finding_callback,
                    **kwargs,
                )
            else:
                scan_coro = wrapper.run(
                    job.target,
                    job.profile,
                    in_scope=job.in_scope,
                    out_of_scope=job.out_of_scope,
                    log_cb=log_callback,
                    finding_cb=live_finding_callback,
                )
            # Profile-aware scanner timeout to permit full CVE and protocol inspection
            if job.profile == "recon":
                coro_timeout = 90.0
            elif job.profile == "unlimited":
                coro_timeout = 600.0
            elif job.profile == "full":
                coro_timeout = 360.0
            else:
                coro_timeout = 180.0

            findings = await asyncio.wait_for(scan_coro, timeout=coro_timeout)

            # Strict perimeter enforcement & reconciliation: ensure any batch findings are captured
            excluded_count = 0
            for f in findings:
                eval_str = f"{f.target} {f.evidence or ''}"
                if is_item_in_scope(eval_str, job.in_scope, job.out_of_scope):
                    if not any(
                        existing.tool == f.tool and existing.vulnerability == f.vulnerability and existing.evidence == f.evidence
                        for existing in job.findings
                    ):
                        job.findings.append(f)
                else:
                    excluded_count += 1

            if excluded_count > 0:
                job.add_log(tool, f"Perimeter filter: Excluded {excluded_count} finding(s) matching out-of-scope rules.")

            tool_findings = [f for f in job.findings if f.tool == tool]
            progress.findings_count = len(tool_findings)
            progress.status = ScannerRunState.completed
            job.add_log(tool, f"Execution completed with {len(tool_findings)} in-scope findings.")
        except asyncio.CancelledError:
            # CancelledError is a BaseException (not Exception) — must be caught explicitly.
            # This fires when the outer phase wait_for timeout cancels the task.
            progress.status = ScannerRunState.cancelled
            progress.error = "Cancelled by phase timeout"
            job.add_log(tool, "⚠️ Scanner task cancelled (phase timeout reached).")
            # Do NOT re-raise: task completes cleanly so the job pipeline can continue.
        except Exception as exc:  # a single scanner failing must not sink the job
            err_msg = str(exc).strip() or type(exc).__name__
            progress.status = ScannerRunState.error
            progress.error = err_msg
            job.add_log(tool, f"Scanner execution note: {err_msg}")
        finally:
            progress.finished_at = now_iso()
            job.updated_at = now_iso()
            try:
                scan_storage.save_job(job)
            except Exception:
                pass

    def get(self, scan_id: str) -> ScanJob | None:
        if scan_id in self._jobs:
            return self._jobs[scan_id]
        
        # Load from persistent SQLite storage
        job_data = scan_storage.get_scan(scan_id)
        if job_data:
            reconstituted = _reconstitute_job(job_data)
            self._jobs[scan_id] = reconstituted
            return reconstituted
        return None

    def list_scans(self, limit: int = 100, requested_by: Optional[str] = None) -> list[ScanStatusResponse]:
        # Sync in-memory jobs to storage
        for job in list(self._jobs.values()):
            try:
                scan_storage.save_job(job)
            except Exception:
                pass

        stored = scan_storage.list_scans(limit=limit, requested_by=requested_by)
        results: list[ScanStatusResponse] = []
        for s in stored:
            sid = s["scan_id"]
            if sid in self._jobs:
                results.append(self._jobs[sid].to_status_response())
            else:
                full_job = self.get(sid)
                if full_job:
                    results.append(full_job.to_status_response())
        return results

    def delete_scan(self, scan_id: str) -> bool:
        if scan_id in self._jobs:
            del self._jobs[scan_id]
        return scan_storage.delete_scan(scan_id)


def _reconstitute_job(job_data: dict) -> ScanJob:
    """Rebuild a live ScanJob instance from persisted SQLite scan record."""
    prog_dict = job_data.get("scanner_progress") or {}
    tools = []
    for t_str in prog_dict.keys():
        try:
            tools.append(ScannerName(t_str))
        except Exception:
            pass
    if not tools:
        tools = [ScannerName.nmap]

    req = ScanStartRequest(
        target=job_data["target"],
        profile=job_data.get("profile", "recon"),
        scanners=tools,
        template=job_data.get("template_id"),
        in_scope=job_data.get("in_scope") or [],
        out_of_scope=job_data.get("out_of_scope") or [],
    )
    job = ScanJob(job_data["scan_id"], req)
    job.template_id = job_data.get("template_id")
    job.template_name = job_data.get("template_name")
    job.created_at = job_data.get("created_at") or job.created_at
    job.updated_at = job_data.get("updated_at") or job.updated_at
    job.in_scope = job_data.get("in_scope") or job.in_scope
    job.out_of_scope = job_data.get("out_of_scope") or job.out_of_scope
    job.requested_by = job_data.get("requested_by", "admin")
    job.logs = job_data.get("logs") or []

    # Restore scanner progress
    restored_progress = {}
    for t_str, p_info in prog_dict.items():
        try:
            tool_enum = ScannerName(t_str)
            status_str = p_info.get("status", "completed")
            if status_str in ("running", "queued"):
                status_str = "completed"
            state_enum = ScannerRunState.completed
            for s in ScannerRunState:
                if s.value == status_str:
                    state_enum = s
                    break
            sp = ScannerProgress(
                tool=tool_enum,
                status=state_enum,
                started_at=p_info.get("started_at"),
                finished_at=p_info.get("finished_at") or now_iso(),
                findings_count=p_info.get("findings_count", 0),
                error=p_info.get("error"),
            )
            restored_progress[tool_enum] = sp
        except Exception:
            pass
    if restored_progress:
        job.scanner_progress = restored_progress

    # Restore findings
    from schemas import Severity, CorrelatedFinding, SeverityDistribution
    restored_findings = []
    valid_enums = {s.value for s in ScannerName}
    for f in job_data.get("findings") or []:
        tool_val = ScannerName(f["tool"]) if f["tool"] in valid_enums else str(f["tool"])
        sev_val = Severity.info
        for s in Severity:
            if s.value == str(f["severity"]).lower():
                sev_val = s
                break
        restored_findings.append(ScannerFinding(
            tool=tool_val,
            target=f["target"],
            vulnerability=f["vulnerability"],
            severity=sev_val,
            confidence=f.get("confidence", 50),
            description=f.get("description", ""),
            evidence=f.get("evidence"),
            reference=f.get("reference"),
        ))
    job.findings = restored_findings

    # Restore Phase 2-5 metadata
    job.current_phase = job_data.get("current_phase") or "completed"
    job.llm_decision = job_data.get("llm_decision")
    job.rag_comparison_summary = job_data.get("rag_comparison_summary")
    job.mcp_executions = job_data.get("mcp_executions") or []
    job.lifecycle_summary = job_data.get("lifecycle_summary")
    if job_data.get("before_severity_distribution"):
        try:
            job._before_severity_distribution = SeverityDistribution(**job_data["before_severity_distribution"])
        except Exception:
            pass
    if job_data.get("after_severity_distribution"):
        try:
            job._after_severity_distribution = SeverityDistribution(**job_data["after_severity_distribution"])
        except Exception:
            pass
    for attr_name, key_name in (
        ("_pre_filter_findings", "pre_filter_findings"),
        ("_filtered_false_positives", "filtered_false_positives"),
    ):
        raw_items = job_data.get(key_name) or []
        if raw_items:
            try:
                setattr(job, attr_name, [CorrelatedFinding(**c) for c in raw_items])
            except Exception:
                pass
    if job._pre_filter_findings:
        fp_ids = {c.correlation_id for c in job._filtered_false_positives}
        job._correlated_cache = [c for c in job._pre_filter_findings if c.correlation_id not in fp_ids]
    return job


job_manager = JobManager()

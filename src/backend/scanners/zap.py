import asyncio
import json
import os
import shutil
import tempfile
from typing import Callable, Optional
from uuid import uuid4

from references import enrich_reference
from schemas import ScannerFinding, ScannerName, Severity
from scanners.base import ScannerWrapper

BINARY = "zap-baseline.py"
RISK_MAP = {
    "3": Severity.high,
    "2": Severity.medium,
    "1": Severity.low,
    "0": Severity.info,
}


def _normalize_alert(alert: dict, target: str) -> ScannerFinding:
    name = alert.get("alert") or alert.get("name") or "Unnamed Finding"
    instances = alert.get("instances") or []
    evidence = None
    if instances and isinstance(instances, list):
        evidence = instances[0].get("uri") or instances[0].get("evidence")
    return ScannerFinding(
        tool=ScannerName.zap,
        target=target,
        vulnerability=name,
        severity=RISK_MAP.get(str(alert.get("riskcode", "0")), Severity.info),
        description=alert.get("desc") or alert.get("description") or "No detailed description provided.",
        evidence=evidence or target,
        reference=enrich_reference(name, alert.get("reference")),
    )


def _normalize_target(target: str) -> str:
    target = target.strip()
    if not (target.startswith("http://") or target.startswith("https://")):
        return f"http://{target}"
    return target


async def _run_real_scan(
    target: str,
    wrapper: ScannerWrapper,
    profile: str = "web",
    timeout: Optional[int] = None,
    in_scope: Optional[list[str]] = None,
    out_of_scope: Optional[list[str]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    finding_cb: Optional[Callable[[ScannerFinding], None]] = None,
) -> list[ScannerFinding]:
    """Invoke the real ZAP baseline scan if installed. Streams output in real time."""
    normalized_target = _normalize_target(target)
    # Profile-tuned spider duration and execution timeout (strictly below JobManager coro_timeout)
    if profile == "recon":
        spider_minutes = "1"
        scan_timeout = timeout or 70
    elif profile == "full":
        spider_minutes = "2"
        scan_timeout = timeout or 240
    elif profile == "unlimited":
        # Unlimited mode: deep spider with bounded ceiling < 600s coro_timeout
        spider_minutes = "3"
        scan_timeout = timeout or 420
    else:  # "web" (default)
        spider_minutes = "1"
        scan_timeout = timeout or 135

    with tempfile.TemporaryDirectory() as tmp_dir:
        report_filename = f"zap_report_{uuid4().hex[:8]}.json"
        tmp_report_path = os.path.join(tmp_dir, report_filename)
        wrk_report_path = os.path.join("/zap/wrk", report_filename)

        # ZAP container writes -J relative to /zap/wrk if available or when containerized
        if os.path.isdir("/zap"):
            try:
                os.makedirs("/zap/wrk", exist_ok=True)
            except Exception:
                pass
            zap_args = ["-t", normalized_target, "-J", report_filename, "-m", spider_minutes, "-I"]
            command = wrapper.build_execution_command(zap_args)
        elif wrapper.uses_container():
            zap_args = ["-t", normalized_target, "-J", report_filename, "-m", spider_minutes, "-I"]
            command = wrapper.build_execution_command(zap_args, mount_dir=f"{tmp_dir}:/zap/wrk:rw")
        else:
            zap_args = ["-t", normalized_target, "-J", tmp_report_path, "-m", spider_minutes, "-I"]
            command = wrapper.build_execution_command(zap_args)

        timeout_label = f"{scan_timeout}s" if scan_timeout is not None else "UNLIMITED (no timeout)"
        if log_cb:
            log_cb(f"Executing: {' '.join(command)} (timeout: {timeout_label}, profile: {profile})")

        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
        except Exception as exc:
            if log_cb:
                log_cb(f"Failed to spawn ZAP process: {exc}")
            return []

        async def read_stream():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text and log_cb:
                    log_cb(text)

        reader_task = asyncio.create_task(read_stream())
        try:
            if scan_timeout is not None:
                await asyncio.wait_for(proc.wait(), timeout=scan_timeout)
            else:
                await proc.wait()
        except asyncio.TimeoutError:
            try:
                proc.terminate()
                await asyncio.sleep(1)
                if proc.returncode is None:
                    proc.kill()
            except Exception:
                pass
            if log_cb:
                log_cb(f"ZAP baseline scan reached profile timeout ({scan_timeout}s). Parsing collected findings.")
        finally:
            if not reader_task.done():
                try:
                    await asyncio.wait_for(reader_task, timeout=1.5)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    reader_task.cancel()

        findings: list[ScannerFinding] = []
        resolved_path = None
        for candidate in (tmp_report_path, wrk_report_path):
            if os.path.exists(candidate):
                resolved_path = candidate
                break

        if resolved_path:
            with open(resolved_path, "r", encoding="utf-8", errors="replace") as f:
                try:
                    report = json.load(f)
                except Exception as err:
                    if log_cb:
                        log_cb(f"ZAP report JSON parse error: {err}")
                    report = {}
            for site in report.get("site", []):
                for alert in site.get("alerts", []):
                    finding = _normalize_alert(alert, target)
                    # Filter out-of-scope finding evidence/targets
                    evidence_str = (finding.evidence or "").lower()
                    target_str = finding.target.lower()
                    is_excluded = False
                    if out_of_scope:
                        for rule in out_of_scope:
                            clean_rule = rule.strip().lower().lstrip("*.")
                            if clean_rule and (clean_rule in evidence_str or clean_rule in target_str):
                                is_excluded = True
                                break
                    if not is_excluded:
                        findings.append(finding)
                        if finding_cb:
                            finding_cb(finding)

            if log_cb:
                log_cb(f"Parsed {len(findings)} real findings from ZAP report at {resolved_path}.")

        return findings


class ZapWrapper(ScannerWrapper):
    name = ScannerName.zap
    binary = BINARY

    async def run(
        self,
        target: str,
        profile: str,
        in_scope: Optional[list[str]] = None,
        out_of_scope: Optional[list[str]] = None,
        log_cb: Optional[Callable[[str], None]] = None,
        finding_cb: Optional[Callable[[ScannerFinding], None]] = None,
    ) -> list[ScannerFinding]:
        if not self.is_available():
            if log_cb:
                log_cb(f"Binary '{self.binary}' not found and container execution unavailable.")
            return []

        if log_cb:
            log_cb(f"Executing ZAP scanner for target: {target}")
        return await _run_real_scan(
            target,
            wrapper=self,
            profile=profile,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            log_cb=log_cb,
            finding_cb=finding_cb,
        )

import asyncio
import json
import os
import shutil
import tempfile
import urllib.parse
from typing import Callable, Optional

from references import enrich_reference
from schemas import ScannerFinding, ScannerName, Severity
from scanners.base import ScannerWrapper

BINARY = "nikto"


def _normalize_item(item: dict, target: str) -> ScannerFinding:
    name = item.get("msg") or item.get("description") or item.get("message") or "Unnamed Finding"
    url = item.get("url") or item.get("uri") or target
    osvdb = item.get("OSVDB") or item.get("osvdb")
    severity = Severity.medium if osvdb else Severity.low
    if any(k in name.lower() for k in ("vulnerable", "remote code", "sql", "injection", "command", "bypass")):
        severity = Severity.high

    return ScannerFinding(
        tool=ScannerName.nikto,
        target=target,
        vulnerability=name,
        severity=severity,
        description=name,
        evidence=url,
        reference=enrich_reference(name, f"OSVDB-{osvdb}" if osvdb else None),
    )


def _parse_nikto_target(target: str) -> tuple[str, Optional[int], bool]:
    cleaned = target.strip()
    is_ssl = cleaned.startswith("https://")
    parse_input = cleaned if cleaned.startswith(("http://", "https://")) else f"http://{cleaned}"
    parsed = urllib.parse.urlparse(parse_input)
    host = parsed.hostname or cleaned.split("/")[0].split(":")[0]
    port = parsed.port
    if port in (443, 8443):
        is_ssl = True
    return host, port, is_ssl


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
    """Invoke the real `nikto` binary if installed. Streams verbose output in real time."""
    clean_host, target_port, is_ssl = _parse_nikto_target(target)

    # Profile-tuned timing (unlimited still bounds infinite wildcard crawls safely)
    if profile == "recon":
        tuning = "12b"
        max_time = "30s"
        scan_timeout = timeout or 45
    elif profile == "full":
        tuning = "1234b"
        max_time = "180s"
        scan_timeout = timeout or 200
    elif profile == "unlimited":
        tuning = "123456789abc"
        max_time = "480s"
        scan_timeout = timeout or 540
    else:  # "web" (default)
        tuning = "123b"
        max_time = "90s"
        scan_timeout = timeout or 120

    with tempfile.TemporaryDirectory() as tmp_dir:
        output_file = os.path.join(tmp_dir, "nikto_output.json")
        nikto_args = [
            "-h", clean_host,
            "-nocheck",
            "-Format", "json",
            "-output", output_file,
            "-Tuning", tuning,
        ]
        if target_port:
            nikto_args.extend(["-p", str(target_port)])
        if is_ssl:
            nikto_args.append("-ssl")
        if max_time:
            nikto_args.extend(["-maxtime", max_time])

        command = wrapper.build_execution_command(nikto_args, mount_dir=tmp_dir)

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
                log_cb(f"Failed to spawn Nikto process: {exc}")
            return []

        captured_stdout: list[str] = []

        async def read_stream():
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").strip()
                if text:
                    captured_stdout.append(text)
                    if log_cb:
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
                await asyncio.sleep(2)
                if proc.returncode is None:
                    proc.kill()
            except Exception:
                pass
            if log_cb:
                log_cb(f"Nikto execution reached profile timeout ({scan_timeout}s). Wrapping up available findings.")
        finally:
            if not reader_task.done():
                try:
                    await asyncio.wait_for(reader_task, timeout=1.5)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    reader_task.cancel()

        findings: list[ScannerFinding] = []
        if os.path.exists(output_file):
            try:
                with open(output_file, "r", encoding="utf-8", errors="replace") as f:
                    content = f.read().strip()
                    report = json.loads(content) if content else None
            except Exception as err:
                if log_cb:
                    log_cb(f"Failed to parse Nikto output JSON: {err}")
                report = None

            vulnerabilities: list[dict] = []
            if isinstance(report, list):
                # Nikto 2.5+ produces a top-level list of target host objects
                for host_entry in report:
                    if isinstance(host_entry, dict):
                        items = host_entry.get("vulnerabilities") or host_entry.get("items") or []
                        if isinstance(items, list):
                            vulnerabilities.extend(items)
            elif isinstance(report, dict):
                items = report.get("vulnerabilities") or report.get("items") or []
                if isinstance(items, list):
                    vulnerabilities.extend(items)

            for item in vulnerabilities:
                if isinstance(item, dict):
                    finding = _normalize_item(item, target)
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

            if log_cb and findings:
                log_cb(f"Parsed {len(findings)} real findings from Nikto output.")

        # Fallback to streaming stdout lines if JSON report was not generated or empty
        if not findings and captured_stdout:
            for l in captured_stdout:
                if l.startswith("+ "):
                    l_lower = l.lower()
                    if any(skip in l_lower for skip in (
                        "platform:", "target ip:", "target hostname:", "target port:",
                        "start time:", "end time:", "host(s) tested", "error: failed to check",
                        "scan terminated:", "maximum execution time", "no cgi directories", "0 host(s) tested"
                    )):
                        continue
                    msg = l[2:].strip()
                    if len(msg) < 5:
                        continue

                    # Classify severity
                    sev = Severity.low
                    if any(w in l_lower for w in ("vulnerable", "sql", "remote code", "traversal", "critical")):
                        sev = Severity.high
                    elif any(w in l_lower for w in ("options:", "outdated", "indexing", "directory", "deprecated", "weak", "disclosure")):
                        sev = Severity.medium

                    finding = ScannerFinding(
                        tool=ScannerName.nikto,
                        target=target,
                        vulnerability=msg[:70].strip(),
                        severity=sev,
                        description=msg,
                        evidence=f"Nikto audit match: {msg}",
                        reference=enrich_reference(msg, "https://cirt.net/Nikto2"),
                    )
                    findings.append(finding)
                    if finding_cb:
                        finding_cb(finding)

            if log_cb and findings:
                log_cb(f"Parsed {len(findings)} real findings from Nikto stdout stream.")

        return findings


class NiktoWrapper(ScannerWrapper):
    name = ScannerName.nikto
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
            log_cb(f"Executing Nikto scanner for target: {target}")
        return await _run_real_scan(
            target,
            wrapper=self,
            profile=profile,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            log_cb=log_cb,
            finding_cb=finding_cb,
        )

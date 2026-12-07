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

BINARY = "sqlmap"


def _clean_host(target: str) -> str:
    cleaned = target.strip()
    if cleaned.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(cleaned)
        return parsed.hostname or cleaned
    return cleaned.split("/")[0].split(":")[0]


async def _run_real_scan(
    target: str,
    wrapper: ScannerWrapper,
    profile: str = "web",
    in_scope: Optional[list[str]] = None,
    out_of_scope: Optional[list[str]] = None,
    log_cb: Optional[Callable[[str], None]] = None,
    finding_cb: Optional[Callable[[ScannerFinding], None]] = None,
) -> list[ScannerFinding]:
    target_url = target if target.startswith(("http://", "https://")) else f"http://{target}"
    clean_host = _clean_host(target)

    # Fast non-destructive parameter and injection heuristic check
    crawl_depth = "1" if profile == "recon" else ("2" if profile in ("web", "full") else "3")
    level = "1" if profile in ("recon", "web") else "2"
    sqlmap_args = [
        "-u", target_url,
        "--batch",
        "--random-agent",
        f"--level={level}",
        "--risk=1",
        "--smart",
        "--technique=BEUSTQ",
        "--threads=2",
        "--timeout=15",
        "--forms",
        f"--crawl={crawl_depth}",
        "--crawl-exclude=(logout|signout|logoff|exit)",
    ]

    command = wrapper.build_execution_command(sqlmap_args)
    timeout_sec = 45.0 if profile == "recon" else (90.0 if profile == "web" else (180.0 if profile == "full" else 360.0))

    if log_cb:
        log_cb(f"Executing: {' '.join(command)} (profile: {profile}, timeout: {timeout_sec}s)")

    output_text = ""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        output_text = stdout.decode("utf-8", errors="replace")
    except asyncio.TimeoutError:
        if log_cb:
            log_cb(f"SQLMap reached timeout ({timeout_sec}s); parsing partial output.")
        if proc is not None:
            try:
                proc.kill()
                stdout, _ = await proc.communicate()
                output_text = stdout.decode("utf-8", errors="replace") if stdout else ""
            except Exception:
                output_text = ""
    except Exception as exc:
        if log_cb:
            log_cb(f"SQLMap execution error: {exc}")
        return []

    findings: list[ScannerFinding] = []

    # Parse SQLMap stdout
    if "is vulnerable" in output_text.lower() or "sql injection" in output_text.lower():
        f = ScannerFinding(
            tool=ScannerName.sqlmap,
            target=clean_host,
            vulnerability="SQL Injection (SQLi) Detected",
            severity=Severity.critical,
            confidence=95,
            description="SQLMap confirmed backend database injection flaw on parameters.",
            evidence=output_text[:300].strip(),
            reference="CWE-89 / OWASP A05:2025 - Injection",
        )
        enrich_reference(f)
        findings.append(f)
        if finding_cb:
            finding_cb(f)
    elif "heuristic (basic) test shows that get parameter" in output_text.lower():
        f = ScannerFinding(
            tool=ScannerName.sqlmap,
            target=clean_host,
            vulnerability="Heuristic SQL Injection Indicator",
            severity=Severity.high,
            confidence=80,
            description="Dynamic parameters trigger database error responses under heuristic payloads.",
            evidence=output_text[:200].strip(),
            reference="CWE-89 / OWASP A05:2025 - Injection",
        )
        enrich_reference(f)
        findings.append(f)
        if finding_cb:
            finding_cb(f)

    return findings


class SqlmapWrapper(ScannerWrapper):
    name = ScannerName.sqlmap
    binary = BINARY

    async def run(
        self,
        target: str,
        profile: str = "web",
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
            log_cb(f"Executing SQLMap scanner for target: {target}")
        return await _run_real_scan(target, self, profile, in_scope, out_of_scope, log_cb, finding_cb)

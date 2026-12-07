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

BINARY = "ffuf"

# Common default endpoint wordlist candidates
WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/dirb/common.txt",
    "/usr/share/wordlists/dirbuster/directory-list-2.3-small.txt",
    "/opt/seclists/Discovery/Web-Content/common.txt",
]


def _clean_host(target: str) -> str:
    cleaned = target.strip()
    if cleaned.startswith(("http://", "https://")):
        parsed = urllib.parse.urlparse(cleaned)
        return parsed.hostname or cleaned
    return cleaned.split("/")[0].split(":")[0]


BUNDLED_WORDLIST = os.path.join(
    os.path.dirname(os.path.dirname(__file__)),
    "data",
    "web_discovery_wordlist.txt",
)


def _get_wordlist() -> Optional[str]:
    if os.path.isfile(BUNDLED_WORDLIST):
        return BUNDLED_WORDLIST
    for path in WORDLIST_CANDIDATES:
        if os.path.isfile(path):
            return path
    return None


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

    findings: list[ScannerFinding] = []
    timeout_sec = 30.0 if profile == "recon" else (60.0 if profile == "web" else (120.0 if profile == "full" else 240.0))

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_wordlist = os.path.join(tmp_dir, "ffuf_words.txt")
        source_wordlist = _get_wordlist()
        if source_wordlist:
            with open(source_wordlist, "r", encoding="utf-8", errors="ignore") as src, open(
                tmp_wordlist, "w", encoding="utf-8"
            ) as dst:
                dst.write(src.read())
        else:
            with open(tmp_wordlist, "w", encoding="utf-8") as dst:
                dst.write("\n".join([
                    "admin", "login", "api", "v1", "v2", ".git/config", ".env", "config",
                    "dashboard", "swagger", "openapi.json", "graphql", "backup",
                    "wp-admin", "actuator", "metrics", "debug", "console"
                ]) + "\n")

        output_json = os.path.join(tmp_dir, "ffuf_out.json")
        ffuf_args = [
            "-u", f"{target_url.rstrip('/')}/FUZZ",
            "-w", tmp_wordlist,
            "-mc", "200,204,301,302,307,401,403",
            "-ac",
            "-o", output_json,
            "-of", "json",
            "-s",
            "-t", "15",
        ]
        command = wrapper.build_execution_command(ffuf_args, mount_dir=tmp_dir)

        if log_cb:
            log_cb(f"Executing: {' '.join(command)} (profile: {profile}, timeout: {timeout_sec}s)")

        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *command,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            await asyncio.wait_for(proc.communicate(), timeout=timeout_sec)
        except asyncio.TimeoutError:
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            if log_cb:
                log_cb(f"Ffuf reached timeout ({timeout_sec}s); parsing partial results.")
        except Exception as exc:
            if log_cb:
                log_cb(f"Ffuf execution error: {exc}")
            return []

        if os.path.exists(output_json):
            try:
                with open(output_json, "r", encoding="utf-8") as f:
                    data = json.load(f)
                for res in data.get("results", []):
                    input_path = res.get("input", {}).get("FUZZ", "")
                    status_code = res.get("status", 0)
                    url = res.get("url", "")

                    severity = Severity.info
                    if input_path in (".env", ".env.local", ".env.production", ".git/HEAD", ".git/config", ".htpasswd", "backup.sql", "backup.zip", "dump.sql", "db.sql", "config.php", "wp-config.php", "phpinfo.php", "encryptionkeys", "actuator/env", "actuator/heapdump"):
                        severity = Severity.high
                    elif input_path in ("admin", "admin/login", "dashboard", "console", "actuator", "swagger", "swagger.json", "openapi.json", "graphql", "setup.php", "rest/admin/application-configuration", "rest/user/whoami", "ftp", "phpmyadmin"):
                        severity = Severity.medium
                    elif status_code in (200, 301, 302):
                        severity = Severity.low

                    finding = ScannerFinding(
                        tool=ScannerName.ffuf,
                        target=f"{clean_host}/{input_path}",
                        vulnerability=f"Discovered Sensitive Endpoint: /{input_path} (HTTP {status_code})",
                        severity=severity,
                        confidence=85,
                        description=f"Ffuf fast fuzzing identified reachable endpoint at {url} returning status code {status_code}.",
                        evidence=f"URL: {url} | Status: {status_code} | Words: {res.get('words', 0)} | Length: {res.get('length', 0)}",
                        reference="CWE-200 / OWASP A01:2025 - Broken Access Control",
                    )
                    enrich_reference(finding)
                    findings.append(finding)
                    if finding_cb:
                        finding_cb(finding)
            except Exception:
                pass

    return findings


class FfufWrapper(ScannerWrapper):
    name = ScannerName.ffuf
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
            log_cb(f"Executing FFuF scanner for target: {target}")
        return await _run_real_scan(target, self, profile, in_scope, out_of_scope, log_cb, finding_cb)

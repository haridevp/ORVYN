"""HexStrike Curated MCP Runner.

Executes security tools either via:
1. Native host execution (when running on Kali Linux or Parrot OS or Linux host)
2. Isolated Docker container invocation (when running on other Linux distros)
"""

import asyncio
from dataclasses import dataclass
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from typing import Any, Callable, Optional
import urllib.parse

import httpx

from environment import ExecutionMode, detect_environment
from references import enrich_reference
from schemas import ScannerFinding, Severity

logger = logging.getLogger("hexstrike.mcp.runner")


@dataclass
class ToolExecutionResult:
    tool: str
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    execution_mode: str
    is_success: bool


class HexStrikeRunner:
    def __init__(self) -> None:
        self.env = detect_environment()
        self.docker_image = os.environ.get("HEXSTRIKE_DOCKER_IMAGE", "pentest-backend:latest")

    def refresh_environment(self) -> None:
        self.env = detect_environment()

    async def run_tool(
        self,
        tool: str,
        args: list[str],
        timeout: int = 120,
        log_cb: Optional[Callable[[str], None]] = None,
    ) -> ToolExecutionResult:
        """Run a security tool respecting Kali/Parrot native execution or Docker containerization."""
        self.refresh_environment()

        from environment import get_container_cli

        # Mode A: Native execution - strictly permitted ONLY on Kali Linux, Parrot OS, or inside a container
        is_kali_or_parrot = self.env.execution_mode in (ExecutionMode.NATIVE_KALI, ExecutionMode.NATIVE_PARROT)
        if (is_kali_or_parrot or self.env.is_docker) and tool in self.env.available_tools:
            cmd = [tool] + args
            if log_cb:
                log_cb(f"[HexStrike-Native] Executing on host: {' '.join(cmd)}")
            return await self._run_subprocess(tool, cmd, timeout, log_cb, mode=self.env.execution_mode.value)

        # Mode B: Containerized tool execution (Strict isolation on all other OSes)
        container_cli = get_container_cli() or "docker"
        if self.env.docker_available or shutil.which(container_cli):
            container_cmd = [
                container_cli,
                "run",
                "--rm",
                "--security-opt",
                "no-new-privileges",
                "--network",
                "host",
                self.docker_image,
                tool,
            ] + args
            if log_cb:
                log_cb(f"[HexStrike-{container_cli.capitalize()}] Executing in container: {' '.join(container_cmd)}")
            return await self._run_subprocess(tool, container_cmd, timeout, log_cb, mode="dockerized_mcp")

        # Container engine unavailable on non-Kali/non-Parrot host
        err_msg = (
            f"Tool '{tool}' requires {container_cli.capitalize()} container execution on {self.env.os_name}. "
            "Native host execution is restricted strictly to Kali Linux or Parrot OS."
        )
        if log_cb:
            log_cb(f"[HexStrike-Error] {err_msg}")
        return ToolExecutionResult(
            tool=tool,
            command=[tool] + args,
            returncode=127,
            stdout="",
            stderr=err_msg,
            execution_mode=self.env.execution_mode.value,
            is_success=False,
        )

    async def _run_subprocess(
        self,
        tool: str,
        cmd: list[str],
        timeout: int,
        log_cb: Optional[Callable[[str], None]] = None,
        mode: str = "native",
    ) -> ToolExecutionResult:
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout_data, stderr_data = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            stdout_str = stdout_data.decode("utf-8", errors="replace")
            stderr_str = stderr_data.decode("utf-8", errors="replace")

            if log_cb and stdout_str:
                for line in stdout_str.splitlines()[:10]:
                    log_cb(f"[{tool}] {line}")

            return ToolExecutionResult(
                tool=tool,
                command=cmd,
                returncode=proc.returncode or 0,
                stdout=stdout_str,
                stderr=stderr_str,
                execution_mode=mode,
                is_success=proc.returncode == 0,
            )
        except asyncio.TimeoutError:
            if proc is not None:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
            if log_cb:
                log_cb(f"[{tool}] Timed out after {timeout} seconds.")
            return ToolExecutionResult(
                tool=tool,
                command=cmd,
                returncode=-1,
                stdout="",
                stderr=f"Execution timed out after {timeout}s",
                execution_mode=mode,
                is_success=False,
            )
        except Exception as exc:
            if log_cb:
                log_cb(f"[{tool}] Execution error: {exc}")
            return ToolExecutionResult(
                tool=tool,
                command=cmd,
                returncode=-1,
                stdout="",
                stderr=str(exc),
                execution_mode=mode,
                is_success=False,
            )

    @staticmethod
    def _normalize_base_url(target: str) -> str:
        raw = target.strip()
        if raw.startswith(("http://", "https://")):
            return raw.rstrip("/")
        return f"http://{raw}".rstrip("/")

    @staticmethod
    def _is_loopback(url: str) -> bool:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        return host in ("localhost", "127.0.0.1", "::1")

    async def execute_template_mcp_tools(
        self,
        target: str,
        template: Any,
        profile: str = "web",
        recommended_tags: Optional[list[str]] = None,
        log_cb: Optional[Callable[[str], None]] = None,
        finding_cb: Optional[Callable[[ScannerFinding], None]] = None,
    ) -> tuple[list[ScannerFinding], list[dict]]:
        """Execute HexStrike MCP active verification probes bound to the selected template."""
        base_url = self._normalize_base_url(target)
        parsed = urllib.parse.urlparse(base_url)
        clean_host = parsed.netloc or parsed.hostname or target
        template_id = getattr(template, "id", "custom")
        mcp_tools = list(getattr(template, "mcp_tools", []) or [
            "hexstrike_http_header_csp_audit",
            "hexstrike_api_endpoint_verify",
        ])

        timeout_sec = 4.0 if profile == "recon" else (6.0 if profile == "web" else 10.0)
        use_trust_env = not self._is_loopback(base_url)

        all_findings: list[ScannerFinding] = []
        execution_records: list[dict] = []

        # Fast DNS pre-check (bounded 0.3s to avoid 5s mDNS/Avahi stalls on mock .local hosts)
        host_for_dns = parsed.hostname or ""
        if host_for_dns and (host_for_dns.endswith(".local") or host_for_dns.endswith(".invalid")):
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(
                        socket.getaddrinfo,
                        host_for_dns,
                        parsed.port or (443 if base_url.startswith("https") else 80),
                    ),
                    timeout=0.3,
                )
            except Exception as dns_exc:
                execution_records.append({
                    "tool": "hexstrike_mcp_probe_suite",
                    "template_id": template_id,
                    "status": "skipped_unreachable",
                    "findings_count": 0,
                    "duration_sec": 0.0,
                    "detail": str(dns_exc) or "DNS lookup timed out",
                })
                return all_findings, execution_records

        def _record_finding(f: ScannerFinding) -> None:
            enrich_reference(f)
            all_findings.append(f)
            if finding_cb:
                finding_cb(f)

        try:
            async with httpx.AsyncClient(
                timeout=timeout_sec,
                verify=False,
                follow_redirects=True,
                trust_env=use_trust_env,
            ) as client:
                # Probe reachability + establish SPA/404 baseline before endpoint tests
                try:
                    root_resp = await client.get(base_url)
                except Exception as exc:
                    if log_cb:
                        log_cb(f"[HexStrike-MCP] Target HTTP unreachable for active probes ({exc}); skipping HTTP probes.")
                    execution_records.append({
                        "tool": "hexstrike_mcp_probe_suite",
                        "template_id": template_id,
                        "status": "skipped_unreachable",
                        "findings_count": 0,
                        "duration_sec": 0.0,
                        "detail": str(exc),
                    })
                    return all_findings, execution_records

                root_body_hash = hashlib.sha256(root_resp.content).hexdigest()
                root_len = len(root_resp.content)
                nonexistent_hash = root_body_hash
                nonexistent_len = root_len
                try:
                    notfound_resp = await client.get(f"{base_url}/__orvyn_nonexistent_probe_404__")
                    if notfound_resp.status_code == 200:
                        nonexistent_hash = hashlib.sha256(notfound_resp.content).hexdigest()
                        nonexistent_len = len(notfound_resp.content)
                except Exception:
                    pass

                # 1. HTTP Security Headers & Dangerous Methods Audit
                if "hexstrike_http_header_csp_audit" in mcp_tools:
                    t0 = time.monotonic()
                    probe_findings = 0
                    headers_lower = {k.lower(): v for k, v in root_resp.headers.items()}
                    required_headers = [
                        ("content-security-policy", "Missing Content-Security-Policy (CSP) Header", Severity.medium, "CWE-693"),
                        ("x-frame-options", "Missing X-Frame-Options Clickjacking Protection", Severity.low, "CWE-1021"),
                        ("x-content-type-options", "Missing X-Content-Type-Options: nosniff Header", Severity.low, "CWE-693"),
                        ("referrer-policy", "Missing Referrer-Policy Header", Severity.info, "CWE-200"),
                    ]
                    if base_url.startswith("https://"):
                        required_headers.append(("strict-transport-security", "Missing Strict-Transport-Security (HSTS) Header", Severity.medium, "CWE-319"))

                    for hdr_name, title, sev, cwe in required_headers:
                        if hdr_name not in headers_lower:
                            _record_finding(ScannerFinding(
                                tool="hexstrike_http_header_csp_audit",
                                target=clean_host,
                                vulnerability=title,
                                severity=sev,
                                confidence=95,
                                description=f"Live HTTP GET {base_url} omitted the defensive '{hdr_name}' response header (verified by HexStrike MCP probe).",
                                evidence=f"GET {base_url} -> HTTP {root_resp.status_code} missing header '{hdr_name}'",
                                reference=f"{cwe} / OWASP A02:2025 - Security Misconfiguration",
                            ))
                            probe_findings += 1

                    for info_hdr in ("x-powered-by", "server"):
                        val = headers_lower.get(info_hdr, "")
                        if val and any(ch.isdigit() for ch in val):
                            _record_finding(ScannerFinding(
                                tool="hexstrike_http_header_csp_audit",
                                target=clean_host,
                                vulnerability=f"Server Version / Stack Disclosure via {info_hdr.title()} Header",
                                severity=Severity.low,
                                confidence=90,
                                description=f"HTTP response exposes software stack version via '{info_hdr}: {val}'.",
                                evidence=f"{info_hdr}: {val} on {base_url}",
                                reference="CWE-200 / OWASP A02:2025 - Information Disclosure",
                            ))
                            probe_findings += 1

                    try:
                        opt_resp = await client.request("OPTIONS", base_url)
                        allow_hdr = opt_resp.headers.get("allow", "") or opt_resp.headers.get("access-control-allow-methods", "")
                        if any(m in allow_hdr.upper() for m in ("TRACE", "PUT", "DELETE")):
                            _record_finding(ScannerFinding(
                                tool="hexstrike_http_header_csp_audit",
                                target=clean_host,
                                vulnerability="Permissive / Potentially Dangerous HTTP Methods Enabled",
                                severity=Severity.low,
                                confidence=85,
                                description=f"OPTIONS preflight advertised sensitive HTTP methods: {allow_hdr}.",
                                evidence=f"OPTIONS {base_url} Allow: {allow_hdr}",
                                reference="CWE-749 / OWASP A02:2025 - Security Misconfiguration",
                            ))
                            probe_findings += 1
                    except Exception:
                        pass

                    execution_records.append({
                        "tool": "hexstrike_http_header_csp_audit",
                        "template_id": template_id,
                        "status": "completed",
                        "findings_count": probe_findings,
                        "duration_sec": round(time.monotonic() - t0, 3),
                        "execution_mode": "mcp_active_probe",
                    })

                # 2. CORS Origin Reflection & Credentialed Wildcard Probe
                if "hexstrike_cors_origin_probe" in mcp_tools:
                    t0 = time.monotonic()
                    probe_findings = 0
                    evil_origin = "https://attacker.orvyn-verify.invalid"
                    try:
                        cors_resp = await client.get(base_url, headers={"Origin": evil_origin})
                        acao = cors_resp.headers.get("access-control-allow-origin", "").strip()
                        acac = cors_resp.headers.get("access-control-allow-credentials", "").strip().lower()
                        if acao == evil_origin:
                            sev = Severity.high if acac == "true" else Severity.medium
                            _record_finding(ScannerFinding(
                                tool="hexstrike_cors_origin_probe",
                                target=clean_host,
                                vulnerability="CORS Arbitrary Origin Reflection Vulnerability",
                                severity=sev,
                                confidence=95,
                                description="Server reflected untrusted Origin header directly in Access-Control-Allow-Origin.",
                                evidence=f"Origin: {evil_origin} -> Access-Control-Allow-Origin: {acao} | Credentials: {acac or 'false'}",
                                reference="CWE-942 / OWASP A01:2025 - Broken Access Control",
                            ))
                            probe_findings += 1
                        elif acao == "*" and acac == "true":
                            _record_finding(ScannerFinding(
                                tool="hexstrike_cors_origin_probe",
                                target=clean_host,
                                vulnerability="Insecure Wildcard CORS with Allow-Credentials",
                                severity=Severity.high,
                                confidence=95,
                                description="Server responded with Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true.",
                                evidence=f"Access-Control-Allow-Origin: * | Access-Control-Allow-Credentials: {acac}",
                                reference="CWE-942 / OWASP A02:2025 - Security Misconfiguration",
                            ))
                            probe_findings += 1
                        elif acao == "*":
                            _record_finding(ScannerFinding(
                                tool="hexstrike_cors_origin_probe",
                                target=clean_host,
                                vulnerability="Overly Permissive Wildcard CORS Policy (Access-Control-Allow-Origin: *)",
                                severity=Severity.low,
                                confidence=90,
                                description="Server sets Access-Control-Allow-Origin: * allowing any external origin to read responses.",
                                evidence=f"GET {base_url} -> Access-Control-Allow-Origin: *",
                                reference="CWE-942 / OWASP A02:2025 - Security Misconfiguration",
                            ))
                            probe_findings += 1
                    except Exception:
                        pass
                    execution_records.append({
                        "tool": "hexstrike_cors_origin_probe",
                        "template_id": template_id,
                        "status": "completed",
                        "findings_count": probe_findings,
                        "duration_sec": round(time.monotonic() - t0, 3),
                        "execution_mode": "mcp_active_probe",
                    })

                # 3. Session Cookie Attribute Audit
                if "hexstrike_cookie_security_audit" in mcp_tools:
                    t0 = time.monotonic()
                    probe_findings = 0
                    cookie_headers: list[tuple[str, str]] = []
                    for probe_path in ("", "/login", "/login.php", "/WebGoat/login", "/rest/user/login"):
                        try:
                            resp = root_resp if probe_path == "" else await client.get(f"{base_url}{probe_path}")
                            for val in resp.headers.get_list("set-cookie"):
                                cookie_headers.append((probe_path or "/", val))
                        except Exception:
                            continue
                    seen_cookie_names = set()
                    for path_label, raw_cookie in cookie_headers:
                        cname = raw_cookie.split("=", 1)[0].strip()
                        if cname in seen_cookie_names:
                            continue
                        seen_cookie_names.add(cname)
                        low = raw_cookie.lower()
                        missing_flags = []
                        if "httponly" not in low:
                            missing_flags.append("HttpOnly")
                        if "samesite" not in low:
                            missing_flags.append("SameSite")
                        if base_url.startswith("https://") and "secure" not in low:
                            missing_flags.append("Secure")
                        if missing_flags:
                            _record_finding(ScannerFinding(
                                tool="hexstrike_cookie_security_audit",
                                target=clean_host,
                                vulnerability=f"Session Cookie '{cname}' Missing Security Flags ({', '.join(missing_flags)})",
                                severity=Severity.medium if "HttpOnly" in missing_flags else Severity.low,
                                confidence=92,
                                description=f"Set-Cookie on {path_label} issued '{cname}' without {', '.join(missing_flags)} protection.",
                                evidence=f"GET {base_url}{path_label} Set-Cookie: {raw_cookie[:160]}",
                                reference="CWE-614 / CWE-1004 / OWASP A07:2025 - Authentication Failures",
                            ))
                            probe_findings += 1
                    execution_records.append({
                        "tool": "hexstrike_cookie_security_audit",
                        "template_id": template_id,
                        "status": "completed",
                        "findings_count": probe_findings,
                        "duration_sec": round(time.monotonic() - t0, 3),
                        "execution_mode": "mcp_active_probe",
                    })

                # 4. Template-Guided API / Sensitive Endpoint Active Verifier (with SPA baseline filter)
                if "hexstrike_api_endpoint_verify" in mcp_tools:
                    t0 = time.monotonic()
                    probe_findings = 0
                    candidate_paths = [
                        ("/robots.txt", "Exposed robots.txt Information Disclosure", Severity.info, ("disallow:", "user-agent:")),
                        ("/.git/config", "Exposed Git Configuration (/.git/config)", Severity.high, ("[core]", "[remote")),
                        ("/.env", "Exposed Environment Variables File (/.env)", Severity.critical, ("=", "SECRET", "KEY", "DB_")),
                        ("/metrics", "Unauthenticated Prometheus / Application Metrics Exposure", Severity.medium, ("process_", "http_", "# TYPE")),
                        ("/swagger.json", "Publicly Exposed Swagger / OpenAPI Specification", Severity.low, ("swagger", "paths", "openapi")),
                        ("/openapi.json", "Publicly Exposed OpenAPI Specification", Severity.low, ("openapi", "paths")),
                        ("/api-docs", "Publicly Exposed API Documentation Portal", Severity.low, ("swagger", "openapi", "paths")),
                        ("/graphql", "Exposed GraphQL Endpoint / Introspection Check", Severity.medium, ("graphql", "must provide query", "data")),
                        ("/rest/admin/application-configuration", "Unauthenticated Application Configuration Exposure (/rest/admin/application-configuration)", Severity.high, ("config", "application")),
                        ("/rest/admin/application-version", "Unauthenticated Application Version Leak (/rest/admin/application-version)", Severity.low, ("version",)),
                        ("/ftp", "Exposed Directory Listing / File Repository (/ftp)", Severity.medium, ("acquisitions", "ftp", "Index of", "legal")),
                        ("/encryptionkeys", "Exposed Cryptographic Keys Directory (/encryptionkeys)", Severity.high, ("jwt", "pem", "key", "pub")),
                        ("/setup.php", "Exposed Database / Application Setup Wizard (/setup.php)", Severity.high, ("setup", "database", "reset", "dvwa")),
                        ("/phpinfo.php", "Exposed phpinfo() Diagnostic Disclosure (/phpinfo.php)", Severity.high, ("php version", "phpinfo()")),
                        ("/actuator", "Unauthenticated Spring Boot Actuator Discovery (/actuator)", Severity.medium, ("_links", "self", "health")),
                        ("/actuator/env", "Exposed Spring Actuator Environment (/actuator/env)", Severity.high, ("propertysources", "activeprofiles")),
                        ("/WebGoat/login", "Accessible WebGoat Authentication Portal", Severity.info, ("webgoat", "password")),
                    ]
                    if "php" in template_id or "wp" in template_id:
                        candidate_paths.extend([
                            ("/wp-json/wp/v2/users", "WordPress User Enumeration REST Endpoint", Severity.medium, ("slug", "name")),
                            ("/xmlrpc.php", "Enabled WordPress XML-RPC Interface", Severity.medium, ("xml-rpc", "post requests")),
                        ])

                    for path, title, sev, markers in candidate_paths:
                        try:
                            resp = await client.get(f"{base_url}{path}")
                            if resp.status_code in (200, 403):
                                body_hash = hashlib.sha256(resp.content).hexdigest()
                                # Reject identical SPA index.html catch-all 200 responses
                                if resp.status_code == 200 and body_hash == nonexistent_hash and len(resp.content) == nonexistent_len:
                                    continue
                                text_low = resp.text[:4000].lower()
                                ctype = resp.headers.get("content-type", "").lower()
                                if resp.status_code == 200 and (
                                    any(m.lower() in text_low for m in markers)
                                    or "application/json" in ctype
                                ):
                                    _record_finding(ScannerFinding(
                                        tool="hexstrike_api_endpoint_verify",
                                        target=f"{clean_host}{path}",
                                        vulnerability=title,
                                        severity=sev,
                                        confidence=92,
                                        description=f"HexStrike MCP active endpoint probe verified HTTP {resp.status_code} ({ctype or 'unknown content-type'}) at {base_url}{path}.",
                                        evidence=f"GET {base_url}{path} -> HTTP {resp.status_code} ({len(resp.content)} bytes) matched expected signature",
                                        reference="CWE-200 / OWASP A01:2025 - Broken Access Control",
                                    ))
                                    probe_findings += 1
                        except Exception:
                            continue

                    execution_records.append({
                        "tool": "hexstrike_api_endpoint_verify",
                        "template_id": template_id,
                        "status": "completed",
                        "findings_count": probe_findings,
                        "duration_sec": round(time.monotonic() - t0, 3),
                        "execution_mode": "mcp_active_probe",
                    })

                # 5. Safe Canary Reflection & DB Error Disclosure Probe
                if "hexstrike_inline_reflection_probe" in mcp_tools:
                    t0 = time.monotonic()
                    probe_findings = 0
                    canary = "OrVyN9xReflectCheck"
                    sql_errors = (
                        "you have an error in your sql syntax",
                        "sqlite_error",
                        "sqlite3::sqlexception",
                        "warning: mysql_",
                        "postgresql",
                        "unclosed quotation mark",
                        "quoted string not properly terminated",
                        "sequelize",
                    )
                    probe_urls = [
                        f"{base_url}/?q={canary}%3Cprobe%3E",
                        f"{base_url}/rest/products/search?q=apple%27%22",
                        f"{base_url}/vulnerabilities/sqli/?id=1%27&Submit=Submit",
                        f"{base_url}/vulnerabilities/xss_r/?name={canary}%3Cb%3E",
                    ]
                    for p_url in probe_urls:
                        try:
                            resp = await client.get(p_url)
                            body_text = resp.text[:8000]
                            body_low = body_text.lower()
                            if f"{canary}<probe>" in body_text or f"{canary}<b>" in body_text:
                                _record_finding(ScannerFinding(
                                    tool="hexstrike_inline_reflection_probe",
                                    target=clean_host,
                                    vulnerability="Reflected Cross-Site Scripting (XSS) Canary Verification",
                                    severity=Severity.high,
                                    confidence=95,
                                    description="Benign canary containing unencoded angle brackets was reflected verbatim in HTTP HTML response.",
                                    evidence=f"GET {p_url} -> reflected unencoded HTML tag payload",
                                    reference="CWE-79 / OWASP A03:2025 - Injection",
                                ))
                                probe_findings += 1
                            elif any(err in body_low for err in sql_errors):
                                matched_err = next(err for err in sql_errors if err in body_low)
                                _record_finding(ScannerFinding(
                                    tool="hexstrike_inline_reflection_probe",
                                    target=clean_host,
                                    vulnerability="SQL Injection / Database Error Leakage Verified",
                                    severity=Severity.critical,
                                    confidence=95,
                                    description=f"Single-quote probe triggered database engine error disclosure ('{matched_err}').",
                                    evidence=f"GET {p_url} -> HTTP {resp.status_code} matched '{matched_err}'",
                                    reference="CWE-89 / OWASP A03:2025 - SQL Injection",
                                ))
                                probe_findings += 1
                        except Exception:
                            continue

                    execution_records.append({
                        "tool": "hexstrike_inline_reflection_probe",
                        "template_id": template_id,
                        "status": "completed",
                        "findings_count": probe_findings,
                        "duration_sec": round(time.monotonic() - t0, 3),
                        "execution_mode": "mcp_active_probe",
                    })

        except Exception as exc:
            if log_cb:
                log_cb(f"[HexStrike-MCP] Execution warning: {exc}")

        if log_cb:
            log_cb(
                f"[HexStrike-MCP] Executed {len(execution_records)} template-bound MCP probes for "
                f"'{template_id}' -> {len(all_findings)} verified findings."
            )
        return all_findings, execution_records


hexstrike_runner = HexStrikeRunner()

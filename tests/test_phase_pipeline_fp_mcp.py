from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sys
import threading
import urllib.parse
import pytest

sys.path.append(str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "backend"))

for _name in ("schemas", "references", "correlation", "job_manager", "scanners", "templates", "environment", "mcp", "rag_triage"):
    sys.modules.pop(_name, None)

from schemas import CorrelatedFinding, ScannerFinding, ScanStartRequest, Severity
from correlation import correlate_findings, duplicate_group_count
from job_manager import ScanJob
from mcp.runner import HexStrikeRunner
from rag_triage import partition_false_positives, triage_correlated_finding_sync
from scanners.nikto import _parse_nikto_target
from scanners.nmap import _extract_target_port, parse_nmap_output
from templates.registry import template_registry


class _RealVulnHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        return

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("Allow", "GET, POST, OPTIONS, TRACE")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        origin = self.headers.get("Origin")

        if parsed.path == "/.env":
            body = b"DB_PASSWORD=test_secret_value\nAPP_KEY=abc123\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/rest/admin/application-configuration":
            body = b'{"config":{"application":{"name":"OWASP TestApp"}}}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
            return

        if parsed.path == "/__orvyn_nonexistent_probe_404__":
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not found")
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "TestServer/1.2.3")
        self.send_header("Set-Cookie", "SESSIONID=testval123; Path=/")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.end_headers()
        qs = urllib.parse.parse_qs(parsed.query)
        q_val = qs.get("q", [""])[0]
        self.wfile.write(f"<html><body>Hello {q_val}</body></html>".encode("utf-8"))


@pytest.mark.anyio
async def test_phase3_mcp_active_probes_against_real_local_http_server():
    server = HTTPServer(("127.0.0.1", 0), _RealVulnHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        runner = HexStrikeRunner()
        tmpl = template_registry.get_template("spa_modern_js_audit")
        assert tmpl is not None

        findings, executions = await runner.execute_template_mcp_tools(
            f"http://127.0.0.1:{port}",
            tmpl,
            profile="web",
        )
        assert len(executions) == 5
        titles = " | ".join(f.vulnerability for f in findings)
        assert "Content-Security-Policy" in titles
        assert "CORS Arbitrary Origin Reflection" in titles
        assert "Missing Security Flags" in titles
        assert "Exposed Environment Variables File" in titles
        assert "Unauthenticated Application Configuration Exposure" in titles
        assert "Reflected Cross-Site Scripting" in titles
    finally:
        server.shutdown()
        server.server_close()


def test_phase4_false_positive_filtering_and_before_after_diff():
    real_sqli = CorrelatedFinding(
        correlation_id="corr-real-1",
        target="127.0.0.1",
        vulnerability="SQL Injection in query parameter",
        severity=Severity.critical,
        confidence=90,
        contributing_tools=["sqlmap", "nuclei"],
        conflicting_severity=False,
        description="Boolean and error-based SQL injection confirmed",
        evidence=["GET http://127.0.0.1:8081/?id=1' -> SQL syntax error"],
        source_finding_ids=["f-1", "f-2"],
    )
    fp_noise = CorrelatedFinding(
        correlation_id="corr-fp-1",
        target="127.0.0.1",
        vulnerability="Nikto Connection Refused Error",
        severity=Severity.medium,
        confidence=50,
        contributing_tools=["nikto"],
        conflicting_severity=False,
        description="Scanner error: connection refused during request burst",
        evidence=["Connection refused at 127.0.0.1:443"],
        source_finding_ids=["f-3"],
    )
    info_hdr = CorrelatedFinding(
        correlation_id="corr-info-1",
        target="127.0.0.1",
        vulnerability="Missing Content-Security-Policy Header",
        severity=Severity.low,
        confidence=85,
        contributing_tools=["zap"],
        conflicting_severity=False,
        description="Missing CSP response header",
        evidence=["HTTP 200 without Content-Security-Policy"],
        source_finding_ids=["f-4"],
    )

    triaged = [triage_correlated_finding_sync(c) for c in (real_sqli, fp_noise, info_hdr)]
    retained, filtered_fps, diff = partition_false_positives(triaged)

    assert diff["before_fp_count"] == 3
    assert diff["after_fp_count"] == 2
    assert diff["filtered_false_positives_count"] == 1
    assert len(retained) == 2
    assert len(filtered_fps) == 1
    assert filtered_fps[0].vulnerability == "Nikto Connection Refused Error"
    assert filtered_fps[0].fp_filter_reason is not None

    # Regression check: '80 bytes' must never match '0 bytes', whereas plaintext HSTS triggers FP
    real_ver = CorrelatedFinding(
        correlation_id="corr-real-80b",
        target="http://127.0.0.1:3000",
        vulnerability="Unauthenticated Application Version Leak (/rest/admin/application-version)",
        severity=Severity.low,
        confidence=45,
        contributing_tools=["hexstrike_api_endpoint_verify"],
        conflicting_severity=False,
        description="Endpoint returned HTTP 200 (80 bytes)",
        evidence=["GET http://127.0.0.1:3000/rest/admin/application-version -> HTTP 200 (80 bytes)"],
        source_finding_ids=["f-5"],
    )
    hsts_http = CorrelatedFinding(
        correlation_id="corr-fp-hsts",
        target="127.0.0.1:3000",
        vulnerability="Suggested security header missing: strict-transport-security.",
        severity=Severity.low,
        confidence=45,
        contributing_tools=["nikto"],
        conflicting_severity=False,
        description="HSTS missing on plain HTTP",
        evidence=["/"],
        source_finding_ids=["f-6"],
    )
    tri2 = [triage_correlated_finding_sync(c) for c in (real_ver, hsts_http)]
    ret2, fps2, _ = partition_false_positives(tri2)
    assert len(ret2) == 1 and "application-version" in ret2[0].vulnerability
    assert len(fps2) == 1 and "strict-transport-security" in fps2[0].vulnerability.lower()

    # Cross-scheme & semantic correlation merge check
    raw_cross = [
        ScannerFinding(tool="zap", target="http://127.0.0.1:3000", vulnerability="Content Security Policy (CSP) Header Not Set", severity=Severity.medium, description="Missing CSP"),
        ScannerFinding(tool="hexstrike_http_header_csp_audit", target="127.0.0.1:3000", vulnerability="Missing Content-Security-Policy (CSP) Header", severity=Severity.low, description="Missing CSP header"),
        ScannerFinding(tool="ffuf", target="http://127.0.0.1:3000", vulnerability="Discovered Sensitive Endpoint: /encryptionkeys (HTTP 200)", severity=Severity.high, description="/encryptionkeys"),
        ScannerFinding(tool="hexstrike_api_endpoint_verify", target="127.0.0.1:3000", vulnerability="Exposed Cryptographic Keys Directory (/encryptionkeys)", severity=Severity.high, description="/encryptionkeys"),
    ]
    corr_cross = correlate_findings(raw_cross)
    assert duplicate_group_count(corr_cross) == 2


def test_unlimited_profile_and_port_extraction_preserved():
    job = ScanJob("scan-unlimited-test", ScanStartRequest(target="http://127.0.0.1:3000", profile="unlimited"))
    assert job.profile == "unlimited"

    assert _extract_target_port("http://127.0.0.1:3000") == 3000
    parsed_nmap = parse_nmap_output(
        "21/tcp closed ftp\n22/tcp filtered ssh\n8081/tcp open http Apache httpd 2.4.25\n",
        "http://127.0.0.1:8081",
    )
    assert any("8081/tcp" in f.vulnerability for f in parsed_nmap)
    assert not any("21/tcp" in f.vulnerability or "22/tcp" in f.vulnerability for f in parsed_nmap)
    host, port, is_ssl = _parse_nikto_target("https://example.org:8443/app")
    assert host == "example.org"
    assert port == 8443
    assert is_ssl is True

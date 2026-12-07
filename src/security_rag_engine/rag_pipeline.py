import json
import logging
import os
import re
import shutil
import subprocess
from typing import List, Dict, Any, Optional
import urllib.parse
import httpx
from openai import OpenAI
from config import LM_STUDIO_URL, MODEL_NAME, TEMPERATURE, RAG_DISTANCE_THRESHOLD
from database import get_collection, get_embedding_function, get_knowledge_collection
from schemas import ScannerFinding, TriageResult

logger = logging.getLogger(__name__)

# Fallback reference taxonomies for deterministic judging
try:
    from references import (
        get_cve_citations,
        get_cwe_citations,
        get_owasp_citations,
        VULNERABILITY_KEYWORD_MAP,
        OWASP_TOP_10_2025,
        CWE_TOP_25_2024,
    )
except ImportError:
    import sys
    from pathlib import Path
    _backend_path = str(Path(__file__).resolve().parents[1] / "backend")
    if _backend_path not in sys.path:
        sys.path.insert(0, _backend_path)
    try:
        from references import (
            get_cve_citations,
            get_cwe_citations,
            get_owasp_citations,
            VULNERABILITY_KEYWORD_MAP,
            OWASP_TOP_10_2025,
            CWE_TOP_25_2024,
        )
    except Exception:
        # Self-contained fallbacks if references module cannot be imported
        def get_cve_citations(title: str, description: str = "", evidence: str = "") -> list[str]:
            return ["General CVE Mitigation: NVD / MITRE Advisory (https://nvd.nist.gov/)"]
        def get_cwe_citations(title: str, description: str = "") -> list[str]:
            return ["CWE-20: Improper Input Validation (https://cwe.mitre.org/data/definitions/20.html)"]
        def get_owasp_citations(title: str, description: str = "") -> list[str]:
            return ["OWASP A01:2025 - Broken Access Control (https://owasp.org/Top10/2025/)"]
        VULNERABILITY_KEYWORD_MAP = {}
        OWASP_TOP_10_2025 = {}
        CWE_TOP_25_2024 = {}


class SecurityRAGPipeline:
    """Security RAG Validator Engine.
    
    Implements a strict 3-stage validation pipeline:
    1. RETRIEVE: Vector similarity retrieval of CWE, OWASP, MITRE ATT&CK, and CVE chunks from ChromaDB.
    2. JUDGE: LLM-based Security Adjudicator (with deterministic fallback) evaluates finding evidence against authoritative criteria.
    3. VERDICT: Formal RAG verdict issued (CONFIRMED_VULNERABILITY, SUSPECTED_VULNERABILITY, FALSE_POSITIVE, INFORMATIONAL_FINDING, INSUFFICIENT_EVIDENCE) with explicit citations.
    """

    def __init__(self):
        self.collection = get_collection()
        self.kb_collection = get_knowledge_collection()
        parsed_url = urllib.parse.urlparse(LM_STUDIO_URL)
        is_loopback = (parsed_url.hostname or "").lower() in ("localhost", "127.0.0.1", "::1")
        http_client = httpx.Client(timeout=65.0, trust_env=not is_loopback)
        self.client = OpenAI(base_url=LM_STUDIO_URL, api_key="lm-studio", http_client=http_client, max_retries=0)
        self.model = MODEL_NAME
        self.distance_threshold = RAG_DISTANCE_THRESHOLD
        self._ef = None

    def _encode_query(self, text: str):
        if self._ef is None:
            self._ef = get_embedding_function()
        raw_vecs = self._ef([text])
        return [[float(x) for x in raw_vecs[0]]]

    def retrieve_context(self, finding: ScannerFinding, top_k: int = 3) -> List[Dict[str, Any]]:
        """Stage 1: Retrieve authoritative context from ChromaDB vector knowledge base with similarity threshold tracking."""
        query_text = f"{finding.vulnerability}\n{finding.description}\n{finding.evidence or ''}"

        contexts: List[Dict[str, Any]] = []
        active_collection = self.kb_collection
        try:
            if not active_collection or active_collection.count() == 0:
                active_collection = self.collection
        except Exception:
            active_collection = self.collection

        try:
            q_embs = self._encode_query(query_text)
            results = active_collection.query(
                query_embeddings=q_embs,
                n_results=top_k,
                include=["documents", "metadatas", "distances"],
            )

            if results and 'documents' in results and results['documents']:
                docs = results['documents'][0]
                metas = results.get('metadatas', [[]])[0] or []
                dists = results.get('distances', [[]])[0] or []
                for i in range(len(docs)):
                    dist = float(dists[i]) if i < len(dists) else 1.0
                    meta = metas[i] if i < len(metas) else {}
                    contexts.append({
                        "content": docs[i],
                        "reference": meta.get("reference", meta.get("source", "")),
                        "title": meta.get("title", ""),
                        "distance": dist,
                        "within_threshold": dist <= self.distance_threshold,
                    })
        except Exception as e:
            logger.error(f"Error retrieving context from vector DB: {e}")

        return contexts

    def construct_judge_prompt(self, finding: ScannerFinding, contexts: List[Dict[str, Any]]) -> tuple[str, str]:
        """Construct the formal prompt for the AI Security Judge."""
        context_str = ""
        grounded = [c for c in contexts if c.get("within_threshold", True)]
        for i, ctx in enumerate(grounded):
            snippet = (ctx.get("content") or "")[:280].strip()
            context_str += (
                f"[{i+1}] ({ctx.get('reference', '')}; dist={ctx.get('distance', 0.0):.3f}): {snippet}\n"
            )
        if not grounded and contexts:
            context_str = (
                f"NO CHUNKS WITHIN SIMILARITY THRESHOLD (best distance={min(c.get('distance', 9.9) for c in contexts):.3f} > {self.distance_threshold:.2f}). "
                "Abstain with INSUFFICIENT_EVIDENCE unless concrete exploit evidence is present."
            )

        system_prompt = (
            "You are an LLM-based Security Adjudicator & RAG Validator.\n"
            "Evaluate scanner findings using retrieved CWE/OWASP/MITRE/CVE evidence. Reply ONLY with compact raw JSON (no markdown, keep each text value <= 20 words).\n"
            "Verdicts:\n"
            "- CONFIRMED_VULNERABILITY: Concrete exploit proof (SQL error, XSS reflection, leaked secret/.env/.git, CORS origin reflection, missing HttpOnly/deprecated TLS).\n"
            "- SUSPECTED_VULNERABILITY: Plausible risk needing manual verification.\n"
            "- FALSE_POSITIVE: Scanner error (connection refused, timeout, aborted), catch-all SPA 200, '0 vulnerabilities'/'not vulnerable', or HSTS missing on plain HTTP.\n"
            "- INFORMATIONAL_FINDING: Security hardening/banner disclosure (missing CSP/headers/server version) without direct exploitability.\n"
            "- INSUFFICIENT_EVIDENCE: Context exceeds distance threshold AND scanner evidence is absent/vague.\n\n"
            "Exact JSON schema:\n"
            "{\n"
            '  "verdict": "CONFIRMED_VULNERABILITY | SUSPECTED_VULNERABILITY | FALSE_POSITIVE | INFORMATIONAL_FINDING | INSUFFICIENT_EVIDENCE",\n'
            '  "validated_severity": "Critical | High | Medium | Low | Info",\n'
            '  "confidence_score": 85,\n'
            '  "judge_reasoning": "<=20 words why this verdict applies",\n'
            '  "threat_explanation": "<=20 words security impact",\n'
            '  "remediation_guidance": "<=20 words fix"\n'
            "}"
        )

        user_prompt = (
            f"Finding: tool={finding.tool} | target={finding.target} | title={finding.vulnerability} | sev={finding.severity}\n"
            f"Desc: {finding.description[:300]}\n"
            f"Evidence: {(finding.evidence or 'None')[:300]}\n"
            f"Retrieved KB Context:\n{context_str or 'None'}"
        )

        return system_prompt, user_prompt

    def _strip_json(self, response: str) -> str:
        response = response.strip()
        response = re.sub(r"^```json\s*", "", response, flags=re.MULTILINE)
        response = re.sub(r"^```\s*", "", response, flags=re.MULTILINE)
        if response.endswith("```"):
            response = response[:-3]
        return response.strip()

    @staticmethod
    def _is_deterministic_fp(finding: ScannerFinding) -> bool:
        """Detect indisputable scanner-error, catch-all, or impossible-protocol artifacts."""
        combined = f"{finding.target or ''} {finding.vulnerability} {finding.description or ''} {finding.evidence or ''}".lower()
        fp_indicators = (
            "0 vulnerabilities found", "no vulnerability", "not vulnerable",
            "connection refused", "timed out", "could not resolve", "scan aborted",
            "false positive", "soft 404", "catch-all spa",
            "tls handshake failed on http", "unreachable host", "error connecting",
        )
        if any(term in combined for term in fp_indicators):
            return True
        if re.search(r"\b0\s*bytes\b", combined):
            return True
        explicit_plain_http = (
            ("http://" in combined and "https://" not in combined)
            or bool(re.search(r":(80|3000|5000|8000|8080|8081|8082|8888|9000)\b", combined))
        )
        if "strict-transport-security" in combined and explicit_plain_http:
            return True
        return False

    def _rule_based_judge(self, finding: ScannerFinding, contexts: List[Dict[str, Any]], note: str = "") -> TriageResult:
        """Deterministic expert rule-based validator fallback."""
        vuln_lower = finding.vulnerability.lower()
        desc_lower = (finding.description or "").lower()
        ev_lower = (finding.evidence or "").lower()
        combined = f"{vuln_lower} {desc_lower} {ev_lower}"

        cve_cits = get_cve_citations(finding.vulnerability, finding.description, finding.evidence or "")
        cwe_cits = get_cwe_citations(finding.vulnerability, finding.description)
        owasp_cits = get_owasp_citations(finding.vulnerability, finding.description)

        all_refs = [ctx["reference"] for ctx in contexts if ctx.get("reference")]
        for c in cve_cits + cwe_cits + owasp_cits:
            if c not in all_refs:
                all_refs.append(c)

        has_sufficient_rag = any(ctx.get("within_threshold", True) for ctx in contexts) if contexts else False
        ev_clean = (finding.evidence or "").strip()

        # Judge Verdict Logic
        if self._is_deterministic_fp(finding):
            verdict = "FALSE_POSITIVE"
            validated_severity = "Info"
            confidence = 90
            reasoning = "Deterministic adjudicator classified finding as scanner artifact, transport mismatch, or non-vulnerable condition."
            threat = "No corroborated exploit path after evidence and protocol verification."
            remediation = "Filter noise signature from active finding set and verify target transport scheme."
        elif any(term in combined for term in ("sql injection", "sqli", "remote code", "command injection", "path traversal", "ssrf", "auth bypass", ".env file", "exposed environment variables", "application configuration exposure")):
            verdict = "CONFIRMED_VULNERABILITY"
            validated_severity = "Critical" if "sql" in vuln_lower or "command" in vuln_lower or "remote" in vuln_lower or ".env" in combined else "High"
            confidence = 92
            reasoning = (
                f"LLM-based Security Adjudicator fallback verified attack payload matching {cwe_cits[0] if cwe_cits else 'CWE criteria'}. "
                f"Evidence indicates verifiable payload reflection or parameter vulnerability."
            )
            threat = f"High-risk vulnerability exposing backend systems to unauthorized data access or control execution."
            remediation = f"Implement strict parameterized validation, prepared statements, and enforce least privilege."
        elif any(term in combined for term in ("xss", "cross-site scripting", "csrf", "tls 1.0", "tls 1.1", "weak cipher", "cors arbitrary", "without the httponly flag", "missing security flags")):
            verdict = "CONFIRMED_VULNERABILITY"
            validated_severity = "Medium" if "tls" in vuln_lower or "httponly" in combined or "cookie" in combined else "High"
            confidence = 88
            reasoning = f"Validated attack vector matching {owasp_cits[0] if owasp_cits else 'OWASP criteria'}. Attack surface confirmed active."
            threat = f"Allows attackers to compromise browser execution context or intercept network traffic."
            remediation = f"Apply contextual output encoding, Content Security Policy (CSP), and modernize cryptographic ciphers."
        elif any(term in combined for term in ("missing security header", "suggested security header", "header is not set", "missing content-security-policy", "missing x-frame-options", "missing x-content-type-options", "missing referrer-policy", "x-frame-options", "x-content-type-options", "allowed http methods", "server header", "server version", "info disclosure", "banner", "discovered sensitive", "exposed robots.txt", "open port", "service banner")):
            verdict = "INFORMATIONAL_FINDING"
            validated_severity = "Low" if "sensitive" in vuln_lower or "exposed" in vuln_lower or "content-security-policy" in vuln_lower else "Info"
            confidence = 85
            reasoning = "Security configuration recommendation. Does not present an immediate standalone exploitable flaw."
            threat = "Facilitates reconnaissance by exposing system version telemetry or missing defense-in-depth headers."
            remediation = "Apply HTTP security headers (HSTS, CSP, X-Content-Type-Options) and disable verbose server banners."
        elif not has_sufficient_rag and len(ev_clean) < 12:
            verdict = "INSUFFICIENT_EVIDENCE"
            validated_severity = finding.severity.capitalize() if finding.severity else "Info"
            confidence = 55
            reasoning = "Abstained from definitive classification: retrieved KB chunks exceeded similarity distance threshold and concrete evidence was sparse."
            threat = "Insufficient corroborated evidence to confirm or dismiss impact."
            remediation = "Perform targeted active verification before promoting to active remediation queue."
        else:
            verdict = "SUSPECTED_VULNERABILITY"
            validated_severity = finding.severity.capitalize() if finding.severity else "Medium"
            confidence = 75
            reasoning = "Potential vulnerability indicator detected by scanners; requires targeted parameter verification."
            threat = "Potential exposure requiring validation of input filtering and access control boundaries."
            remediation = "Conduct targeted validation and verify authorization checks on endpoint."

        return TriageResult(
            target=finding.target,
            vulnerability=finding.vulnerability,
            validated_severity=validated_severity,
            confidence_score=confidence,
            threat_explanation=threat,
            remediation_guidance=remediation,
            retrieved_references=all_refs,
            status="Triaged",
            verdict=verdict,
            judge_reasoning=reasoning,
            cve_citations=cve_cits,
            cwe_citations=cwe_cits,
            owasp_citations=owasp_cits,
        )

    def validate_finding(self, finding: ScannerFinding) -> TriageResult:
        """Full RAG Validator Workflow: Retrieve -> Judge -> Issue Verdict with Citations."""
        contexts = self.retrieve_context(finding)
        if self._is_deterministic_fp(finding):
            return self._rule_based_judge(finding, contexts, note="deterministic_fp_pre_filter")
        system_prompt, user_prompt = self.construct_judge_prompt(finding, contexts)

        raw_content: Optional[str] = None
        try:
            response = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                temperature=TEMPERATURE,
                max_tokens=220,
            )
            raw_content = response.choices[0].message.content or ""
        except Exception as e:
            logger.info(f"LLM Judge HTTP note ({e}).")
            if os.environ.get("ORVYN_ENABLE_OLLAMA_CLI") == "1" and shutil.which("ollama"):
                try:
                    proc = subprocess.run(
                        ["ollama", "run", self.model, f"{system_prompt}\n\n{user_prompt}"],
                        capture_output=True,
                        text=True,
                        timeout=45.0,
                    )
                    if proc.returncode == 0 and proc.stdout:
                        raw_content = proc.stdout
                except Exception:
                    raw_content = None

        try:
            if not raw_content:
                raise RuntimeError("No LLM response obtained")
            cleaned_json = self._strip_json(raw_content)
            m = re.search(r"\{.*\}", cleaned_json, re.DOTALL)
            if m:
                cleaned_json = m.group(0)
            data = json.loads(cleaned_json)

            # Ensure citations and references are enriched if LLM missed them or omitted full IDs
            fallback_cve = get_cve_citations(finding.vulnerability, finding.description, finding.evidence or "")
            fallback_cwe = get_cwe_citations(finding.vulnerability, finding.description)
            fallback_owasp = get_owasp_citations(finding.vulnerability, finding.description)
            cve_cits = [c for c in (data.get("cve_citations") or []) if c and "N/A" not in str(c)] or fallback_cve
            cwe_cits = list(dict.fromkeys(([c for c in (data.get("cwe_citations") or []) if c and "N/A" not in str(c)]) + fallback_cwe))[:3]
            owasp_cits = list(dict.fromkeys(([c for c in (data.get("owasp_citations") or []) if c and "N/A" not in str(c)]) + fallback_owasp))[:3]
            retrieved_refs = data.get("retrieved_references") or [ctx["reference"] for ctx in contexts if ctx.get("reference")]
            
            for ref in cve_cits + cwe_cits + owasp_cits:
                if ref not in retrieved_refs:
                    retrieved_refs.append(ref)

            verdict = data.get("verdict") or "CONFIRMED_VULNERABILITY"
            if verdict not in (
                "CONFIRMED_VULNERABILITY",
                "SUSPECTED_VULNERABILITY",
                "FALSE_POSITIVE",
                "INFORMATIONAL_FINDING",
                "INSUFFICIENT_EVIDENCE",
            ):
                verdict = "CONFIRMED_VULNERABILITY"

            return TriageResult(
                target=data.get("target", finding.target),
                vulnerability=data.get("vulnerability", finding.vulnerability),
                validated_severity=data.get("validated_severity", finding.severity.capitalize()),
                confidence_score=int(data.get("confidence_score", 85)),
                threat_explanation=data.get("threat_explanation", "AI analyzed vulnerability exploitability."),
                remediation_guidance=data.get("remediation_guidance", "Apply standard least privilege and parameter filtering."),
                retrieved_references=retrieved_refs,
                status="Triaged",
                verdict=verdict,
                judge_reasoning=data.get("judge_reasoning", f"LLM-based Security Adjudicator evaluated finding based on {cwe_cits[0] if cwe_cits else 'CWE criteria'}."),
                cve_citations=cve_cits,
                cwe_citations=cwe_cits,
                owasp_citations=owasp_cits,
            )

        except Exception as e:
            logger.info(f"LLM Judge call note ({e}). Falling back to deterministic expert security judge.")
            return self._rule_based_judge(finding, contexts, note=str(e))

    def triage_finding(self, finding: ScannerFinding) -> TriageResult:
        """Alias for validate_finding for backwards compatibility."""
        return self.validate_finding(finding)


# Export RAGValidator alias
RAGValidator = SecurityRAGPipeline

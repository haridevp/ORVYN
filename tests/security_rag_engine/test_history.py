import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src" / "security_rag_engine"))

# src/backend and src/security_rag_engine both use bare intra-package imports
# (e.g. `import schemas`) so they can run flat inside their own Docker image.
# When both live on sys.path in the same pytest session, whichever test file
# imports first "wins" the bare name for the rest of the run. Evict any stale
# cached module so this file always gets *this* package's version.
for _name in ("schemas", "config", "database", "historical_engine", "knowledge_loader", "mcp_bridge", "memory_service", "models_db", "rag_pipeline"):
    sys.modules.pop(_name, None)

from src.security_rag_engine.models_db import Base
from src.security_rag_engine.memory_service import (
    MemoryService,
    compute_canonical_signature,
    compute_fingerprint,
)
from src.security_rag_engine.schemas import ScanRunRecord, ScannerFinding

@pytest.fixture
def db_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(bind=engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = TestingSessionLocal()
    yield db
    db.close()

def test_fingerprint_immutability():
    # Test whitespace/formatting invariance for fingerprints & canonical tuples
    fp1 = compute_fingerprint("target.com", "Nuclei", "XSS", " <script>alert(1)</script> ")
    fp2 = compute_fingerprint("target.com", "Nuclei", "XSS", "<script>alert(1)</script>")
    assert fp1 == fp2

    sig1 = compute_canonical_signature(
        "http://Target.com/", "SQL Injection", "GET http://target.com/api/item/?b=2&a=1", "CWE-89"
    )
    sig2 = compute_canonical_signature(
        "target.com", "SQLi", "GET http://target.com/api/item?a=1&b=2", "CWE-89"
    )
    assert sig1 == sig2 == "target.com|80|/api/item|CWE-89|a,b"

def test_memory_engine_lifecycle_not_observed_recurring_and_verified_resolved(db_session):
    ms = MemoryService(db_session)

    # Scan 1 with [XSS, SQLi] -> both New
    finding_xss = ScannerFinding(tool="ZAP", target="app", vulnerability="XSS", severity="High", description="...", evidence="<script>", reference="CWE-79")
    finding_sqli = ScannerFinding(tool="Nuclei", target="app", vulnerability="SQLi", severity="Critical", description="...", evidence="' OR 1=1", reference="CWE-89")

    scan1 = ScanRunRecord(
        scan_id="scan-1",
        target="app",
        scanner_tools_used="ZAP,Nuclei",
        findings=[finding_xss, finding_sqli]
    )

    run1 = ms.record_scan(scan1)
    assert len(run1.findings) == 2
    assert all(f.status == "New" for f in run1.findings)
    assert all(f.canonical_signature is not None and f.evidence_hash is not None for f in run1.findings)

    # Scan 2 with [SQLi, SSRF] -> SQLi Persistent, XSS becomes Not Observed (NOT Resolved prematurely!), SSRF New
    finding_ssrf = ScannerFinding(tool="Nuclei", target="app", vulnerability="SSRF", severity="High", description="...", evidence="http://169.254.169.254", reference="CWE-918")

    scan2 = ScanRunRecord(
        scan_id="scan-2",
        target="app",
        scanner_tools_used="Nuclei",
        findings=[finding_sqli, finding_ssrf]
    )

    run2 = ms.record_scan(scan2)
    assert len(run2.findings) == 3  # SQLi (Persistent), SSRF (New), XSS (Not Observed)
    statuses2 = {f.vulnerability_title: f.status for f in run2.findings}
    assert statuses2["SQLi"] == "Persistent"
    assert statuses2["SSRF"] == "New"
    assert statuses2["XSS"] == "Not Observed"

    diff12 = ms.compare_scans("scan-1", "scan-2")
    assert diff12.summary["new"] == 1
    assert diff12.summary["persistent"] == 1
    assert diff12.summary["not_observed"] == 1
    assert diff12.summary["resolved"] == 0

    # Targeted retest confirms SSRF remediation -> Resolved, whereas XSS recurs in Scan 3 -> Recurring
    ssrf_fp = compute_fingerprint("app", "Nuclei", "SSRF", "http://169.254.169.254")
    assert ms.verify_resolved("app", ssrf_fp, retest_observed=False, scan_id="scan-2") == "Resolved"

    scan3 = ScanRunRecord(
        scan_id="scan-3",
        target="app",
        scanner_tools_used="ZAP,Nuclei",
        findings=[finding_sqli, finding_xss]
    )
    run3 = ms.record_scan(scan3)
    statuses3 = {f.vulnerability_title: f.status for f in run3.findings}
    assert statuses3["SQLi"] == "Persistent"
    assert statuses3["XSS"] == "Recurring"
    assert "SSRF" not in statuses3  # Already confirmed Resolved in Scan 2

    diff23 = ms.compare_scans("scan-2", "scan-3")
    assert diff23.summary["recurring"] == 1
    assert diff23.summary["persistent"] == 1

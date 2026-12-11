"""
reviewer_agent.py - Reviewer Agent.

Job: check the AI-written report BEFORE anyone trusts it. It does not use
AI - it uses strict, repeatable checks, so a mistake by Gemini is caught
the same way every time:

  1. Every evidence ID cited in the report must really exist in the evidence.
  2. Every IP address mentioned must appear in the evidence.
  3. Denied actions must not be described as successful.
  4. "Possible" findings must not be described as confirmed.
  5. The severity in the report must match the Risk Agent's severity.
  6. All required sections must be present.
  7. The report should cite most of the key evidence.
"""
import re

ID_PATTERN = re.compile(r"\b(?:AUTH-\d{6}|ACT-\d{6}|ALR-\d{4}|TI-\d{4}|INC-\d{4}-\d{3}|PB-\d{2})\b")
IP_PATTERN = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

ESCALATION_OVERCLAIMS = [
    r"successfully escalat", r"gained (?:admin|root|elevated|privileged)",
    r"obtained (?:admin|root|elevated)", r"privileges were escalated",
    r"escalated (?:their |its )?privileges", r"became (?:an )?admin",
]
CERTAINTY_OVERCLAIMS = [
    r"confirmed (?:data )?(?:breach|exfiltration)", r"data was (?:stolen|exfiltrated)",
    r"definitely", r"proves? that (?:customer )?data",
]
REQUIRED_SECTIONS = ["Summary", "Confirmed facts", "Possibilities", "Recommended next steps"]


def allowed_ids(evidence):
    ids = set()
    for f in evidence["facts"]:
        ids.update(f["evidence_ids"])
    for r in evidence["risk_reasons"]:
        ids.update(r["evidence"])
    for t in evidence["threat_intel"]:
        if t.get("ti_id"):
            ids.add(t["ti_id"])
    for k in evidence.get("relevant_knowledge", []):
        ids.add(k["id"])
    return ids


def review(report_text, evidence):
    issues, low = [], report_text.lower()
    ok_ids = allowed_ids(evidence)

    # 1. Citations must exist
    cited = set(ID_PATTERN.findall(report_text))
    invented = sorted(cited - ok_ids)
    if invented:
        issues.append(f"Cites evidence IDs that are not in the evidence: {invented}")

    # 2. IPs must exist
    evidence_text = str(evidence)
    unknown_ips = sorted({ip for ip in IP_PATTERN.findall(report_text) if ip not in evidence_text})
    if unknown_ips:
        issues.append(f"Mentions IP addresses not found in the evidence: {unknown_ips}")

    # 3. Denied escalation must not be called a success
    priv_all_denied = any(r["factor"] == "privilege_escalation_attempt" and "denied" in r["detail"]
                          for r in evidence["risk_reasons"])
    if priv_all_denied:
        for p in ESCALATION_OVERCLAIMS:
            if re.search(p, low):
                issues.append(f"Describes a DENIED privilege escalation as successful (matched '{p}').")

    # 4. Possibilities must not become certainties
    if "possible" in evidence["classification"] or evidence["open_questions"]:
        for p in CERTAINTY_OVERCLAIMS:
            m = re.search(p, low)
            if m and not re.search(r"(not|no|cannot|can't|unconfirmed|un-?known)[^.]{0,40}" + p, low):
                issues.append(f"States as certain something the evidence leaves open (matched '{m.group(0)}').")

    # 5. Severity must match
    summary = low.split("confirmed facts")[0]
    if evidence["severity"] not in summary:
        issues.append(f"Summary does not state the severity '{evidence['severity']}'.")
    for other in ["none", "low", "medium", "high", "critical"]:
        if other != evidence["severity"] and re.search(rf"severity\W+(?:is\W+)?{other}\b", summary):
            issues.append(f"Summary gives severity '{other}' but the Risk Agent said '{evidence['severity']}'.")

    # 6. Sections
    for s in REQUIRED_SECTIONS:
        if s.lower() not in low:
            issues.append(f"Missing section: '{s}'.")

    # 7. Coverage of key evidence (warning only)
    key_ids = {i for r in evidence["risk_reasons"] for i in r["evidence"]}
    coverage = len(key_ids & cited) / len(key_ids) if key_ids else 1.0
    warnings = []
    if coverage < 0.5:
        warnings.append(f"Report cites only {coverage:.0%} of the key evidence behind the risk score.")

    return {"passed": not issues, "issues": issues, "warnings": warnings,
            "citation_coverage": round(coverage, 2), "ids_cited": sorted(cited)}
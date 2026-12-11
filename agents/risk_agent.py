"""
risk_agent.py - Risk Assessment Agent (version 1, no AI yet).

Job: turn the evidence from the Log and Threat Intel agents into a score,
a severity and a classification - and show exactly WHY (every point is
listed with the evidence it came from). An interviewer can audit it line by line.
"""
from agents import tools

POINTS = {
    "malicious_ip": 40, "suspicious_ip": 20, "unknown_external_ip": 10,
    "unmanaged_device": 15, "wrong_passwords_before_login": 10,
    "mfa_failed_then_approved": 15, "unfamiliar_location": 10, "off_hours": 5,
    "restricted_access_success": 20, "restricted_access_denied": 5,
    "privilege_escalation_attempt": 15,
    "large_upload_to_risky_destination": 30,
}
SEVERITY_BANDS = [(100, "critical"), (60, "high"), (30, "medium"), (10, "low"), (0, "none")]


def _device(device_id):
    rows = tools._query("SELECT * FROM devices WHERE device_id = ?", (device_id,))
    return rows[0] if rows else None


def assess(log_report, ti_results, start, end):
    ti = {r["indicator"]: r for r in ti_results}
    reasons = []

    def add(key, detail, evidence):
        reasons.append({"factor": key, "points": POINTS[key], "detail": detail, "evidence": evidence})

    exfil_signal = False
    for s in log_report["sessions"]:
        if not (s["login_flags"] or s["activity_flags"]):
            continue
        ev = [s["login_event"]]
        ip_info = ti.get(s["source_ip"], {})
        verdict = ip_info.get("verdict")
        if verdict == "malicious":
            add("malicious_ip", f"{s['source_ip']} rated malicious", ev + [ip_info.get("ti_id")])
        elif verdict == "suspicious":
            add("suspicious_ip", f"{s['source_ip']} rated suspicious", ev + [ip_info.get("ti_id")])
        elif verdict == "unknown":
            add("unknown_external_ip", f"{s['source_ip']} not in threat feeds", ev)

        flags = " ".join(s["login_flags"])
        dev = _device(s["device_id"])
        if dev is None or not dev["is_managed"]:
            add("unmanaged_device", f"{s['device_id']} is not a managed company device", ev)
        if "wrong-password" in flags:
            add("wrong_passwords_before_login", "wrong passwords just before login", ev)
        if "MFA failed" in flags:
            add("mfa_failed_then_approved", "MFA failed before approval", ev)
        # A different city only matters if the IP is NOT our own infrastructure
        if "differs from home" in flags and verdict not in ("benign", "internal"):
            add("unfamiliar_location", f"login from {s['location']}", ev)
        if "outside usual hours" in flags:
            add("off_hours", "login outside working hours", ev)

        priv_counted = False
        for a in tools.get_session_activity(s["session_id"]):
            aid = [a["activity_id"]]
            if a["action"] in ("role_change_request", "sudo_attempt") and not priv_counted:
                add("privilege_escalation_attempt", f"{a['action']} ({a['status']})", aid)
                priv_counted = True
            elif a["resource_sensitivity"] == "restricted" and a["action"] not in ("role_change_request", "sudo_attempt"):
                key = "restricted_access_success" if a["status"] == "success" else "restricted_access_denied"
                add(key, f"{a['action']} {a['resource']} ({a['status']})", aid)
            if a["action"] == "file_upload" and a["status"] == "success" and (a["bytes_transferred"] or 0) >= 100_000_000:
                dest = ti.get(a["resource"].split("/")[2], {})
                if dest.get("verdict") not in ("benign", "internal"):
                    add("large_upload_to_risky_destination",
                        f"{a['bytes_transferred'] / 1e6:.0f} MB to {a['resource'].split('/')[2]} "
                        f"({dest.get('verdict', 'unknown')})", aid + [dest.get("ti_id")])
                    exfil_signal = True

    score = sum(r["points"] for r in reasons)
    severity = next(name for limit, name in SEVERITY_BANDS if score >= limit)
    any_flags = any(s["login_flags"] or s["activity_flags"] for s in log_report["sessions"])
    had_alerts = bool(tools.get_alerts(user_id=log_report["user_id"], start=start, end=end))

    if score < 30:
        if any_flags or had_alerts:
            classification = "benign_false_positive"
        else:
            classification = "benign_normal_activity"
    elif score < 100:
        classification = "suspicious_login_possible_account_compromise"
    else:
        classification = ("likely_account_compromise_with_possible_data_exfiltration"
                          if exfil_signal else "likely_account_compromise")

    for r in reasons:
        r["evidence"] = [e for e in r["evidence"] if e]
    return {"score": score, "severity": severity, "classification": classification,
            "reasons": reasons}
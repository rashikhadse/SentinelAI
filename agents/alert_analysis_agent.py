"""
alert_analysis_agent.py - Alert Analysis Agent.

Job: understand the alerts before digging into logs:
  * gather ALL alerts for the user (and IP) in the window, not just one
  * group them by category
  * map each to a likely MITRE ATT&CK technique (the industry's common
    vocabulary for attacker behaviour - interviewers love this)
  * describe the possible attack story the alerts suggest (a hypothesis,
    NOT a conclusion - the other agents test it)
"""
from agents import tools

ALERT_KNOWLEDGE = {
    # alert_type: (category, MITRE technique, short meaning)
    "password_spray":               ("authentication", "T1110.003 Password Spraying", "one IP guessing passwords on many accounts"),
    "multiple_failed_logins":       ("authentication", "T1110 Brute Force", "repeated wrong passwords on one account"),
    "unfamiliar_sign_in":           ("authentication", "T1078 Valid Accounts", "login from a new place or device"),
    "impossible_travel":            ("authentication", "T1078 Valid Accounts", "logins too far apart to be one person"),
    "unusual_file_access":          ("data_access", "T1213 Data from Information Repositories", "files outside the user's normal work"),
    "sensitive_data_access":        ("data_access", "T1213 Data from Information Repositories", "restricted data accessed"),
    "privilege_escalation_attempt": ("privilege", "T1098 Account Manipulation", "trying to gain admin rights"),
    "large_outbound_transfer":      ("exfiltration", "T1567 Exfiltration Over Web Service", "big upload to an outside site"),
}
STAGE_ORDER = ["authentication", "data_access", "privilege", "exfiltration"]


def analyse(plan):
    start, end = plan["window"]
    alerts = {a["alert_id"]: a for a in tools.get_alerts(user_id=plan["primary_user"], start=start, end=end)}
    for aid in plan["alert_ids"]:                       # include the starting alert (may have no user)
        for a in tools._query("SELECT * FROM security_alerts WHERE alert_id = ?", (aid,)):
            alerts[a["alert_id"]] = a

    analysed = []
    for a in sorted(alerts.values(), key=lambda x: x["timestamp"]):
        cat, mitre, meaning = ALERT_KNOWLEDGE.get(a["alert_type"], ("other", "unmapped", a["alert_type"]))
        analysed.append({"alert_id": a["alert_id"], "time": a["timestamp"], "type": a["alert_type"],
                         "severity": a["severity"], "category": cat, "mitre": mitre, "meaning": meaning})

    stages = [s for s in STAGE_ORDER if any(x["category"] == s for x in analysed)]
    if len(stages) >= 3:
        hypothesis = ("Alerts span " + " -> ".join(stages) +
                      ". This matches a multi-stage attack pattern; logs must confirm each stage.")
    elif analysed:
        hypothesis = (f"{len(analysed)} alert(s) in category {', '.join(stages)}. "
                      "Could be an attack or a benign explanation; check context.")
    else:
        hypothesis = "No alerts in this window."
    return {"alerts": analysed, "stages": stages, "hypothesis": hypothesis}
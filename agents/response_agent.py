"""
response_agent.py - Response Agent.

Job: recommend containment and remediation actions that FIT the evidence.
Each action says:
  * why (the evidence or playbook behind it)
  * whether it is reversible
  * whether a human must approve it first (human-in-the-loop)

The agent RECOMMENDS. It never executes anything itself.
"""


def recommend(risk, threat_intel, log_report, knowledge):
    cls = risk["classification"]
    actions = []

    def add(action, why, reversible=True, needs_approval=False):
        actions.append({"action": action, "why": why, "reversible": reversible,
                        "needs_human_approval": needs_approval})

    bad_ips = [t["indicator"] for t in threat_intel if t["verdict"] in ("malicious", "suspicious") and t["type"] == "ipv4"]
    bad_domains = [t["indicator"] for t in threat_intel if t["verdict"] in ("malicious", "suspicious") and t["type"] == "domain"]
    user = log_report["user_id"]

    if cls.startswith("benign"):
        add("Close the case as a false positive with a written explanation." if cls == "benign_false_positive"
            else "No action needed; close the review.", "No risk factors above threshold.")
        if cls == "benign_false_positive":
            add("Raise a detection-rule tuning request.", "Avoid repeat false alarms (PB-04).")
        return actions

    if cls.startswith("suspicious"):
        add(f"Contact {user} through a separate trusted channel to verify the activity.",
            "Evidence is ambiguous; verification first (PB-03).")
        add(f"Revoke {user}'s active sessions and require a password reset.",
            "Low-cost precaution while verifying.")
        for ip in bad_ips:
            add(f"Monitor or temporarily block {ip}.", "IP has a poor reputation.")
        add("Escalate to account-compromise response if the user does not recognise the activity.",
            "PB-03 step 5.")
        return actions

    # likely compromise (high / critical)
    add(f"Revoke all sessions and tokens for {user} immediately.",
        "Attacker session may still be active (PB-01).")
    add(f"Lock {user}'s account until the user is verified.",
        "Stops further misuse; disrupts the employee's work.", reversible=True, needs_approval=True)
    for ip in bad_ips:
        add(f"Block {ip} at the identity provider and firewall.", "Malicious/suspicious source IP.")
    for d in bad_domains:
        add(f"Block {d} at the web proxy.", "Destination of a large upload (PB-02).")
    add("Force password resets for every account the same IP attempted.",
        "Spray targets may share weak passwords (PB-01).")
    add("Preserve logs and check proxy/DLP data to identify exactly what was uploaded.",
        "Upload size alone does not prove content (PB-02).", reversible=True)
    if "exfiltration" in cls:
        add("Notify Legal and Privacy within 24 hours.",
            "Restricted/customer data may be involved (PB-02).", reversible=False, needs_approval=True)
    add("Investigate how MFA was satisfied.", "Open question from the logs.")
    return actions
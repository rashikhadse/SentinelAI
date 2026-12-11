"""
playbooks.py - the company's (simulated) incident-response policies.

These are the documents the RAG Knowledge Agent searches. In a real company
they would be PDFs or wiki pages; here they are plain text so they are easy
to read and edit.
"""

PLAYBOOKS = [
    {
        "id": "PB-01",
        "title": "Account Compromise Response",
        "text": """Use when there is evidence that an attacker has signed in as an employee.
Immediate containment (within 30 minutes of a high or critical finding):
1. Revoke all active sessions and refresh tokens for the account.
2. Disable or lock the account until the user is verified.
3. Reset the password and re-register MFA from a trusted device.
4. Block the source IP addresses at the identity provider and perimeter.
Investigation:
- Review every session from the suspicious IP and device, including sessions never logged out.
- Check whether the same IP targeted other accounts; force password resets for any account that received attempts.
- Determine how MFA was satisfied (fatigue approval, token theft, or legacy protocol).
Do not delete logs or the account; evidence must be preserved.""",
    },
    {
        "id": "PB-02",
        "title": "Suspected Data Exfiltration",
        "text": """Use when sensitive data may have left the company.
1. Block the destination domain or IP at the proxy and firewall.
2. Preserve proxy, DLP and endpoint logs for the affected sessions.
3. Establish exactly what was transferred: file names, sizes, and whether uploads completed. Size alone does not prove content.
4. Do not state that a breach is confirmed until the transferred content is identified.
5. If restricted or customer data may be involved, notify the Legal and Privacy team within 24 hours so they can assess regulatory notification duties.
6. Request takedown from the hosting provider where possible.
Large uploads to approved, allowlisted destinations (for example the contracted backup provider) are expected and should be compared with previous scheduled transfers before escalation.""",
    },
    {
        "id": "PB-03",
        "title": "Suspicious Login Verification",
        "text": """Use for logins from new countries, new devices or after repeated failures, when there is no clear evidence of malicious activity yet.
1. Contact the user through a separate, trusted channel (phone or their manager), never by replying to the suspicious session or email.
2. Ask whether they are travelling, using a new device, or using a VPN.
3. While waiting, revoke sessions and require a password reset as a low-cost precaution.
4. If the user confirms the activity, enroll the new device and close the case with notes.
5. If the user does not recognise the activity, escalate to PB-01 Account Compromise Response.
Travelling employees, hotel networks and commercial VPNs frequently cause these alerts. Do not disable revenue-critical accounts without verification unless there is clear malicious evidence.""",
    },
    {
        "id": "PB-04",
        "title": "Alert Triage and False Positives",
        "text": """Every alert must be checked against context before escalation.
- Read the failure reason: 'password_expired' followed by a self-service reset is normal behaviour.
- Check whether an IP belongs to company infrastructure (corporate VPN egress nodes appear in foreign countries).
- Compare with the same activity in previous weeks; recurring scheduled jobs are usually benign.
- Device continuity (same managed laptop) is strong evidence that the same person is involved.
Close confirmed false positives with a clear explanation and raise a tuning request for the detection rule.""",
    },
    {
        "id": "PB-05",
        "title": "Privilege Escalation Attempts",
        "text": """Use when an account requests admin roles or runs sudo without authorisation.
- A denied attempt is still a strong signal of intent, especially from a non-privileged account outside working hours.
- Report it as an ATTEMPT. Never describe denied actions as successful escalation.
- Review what the account successfully accessed around the same time.
- Confirm that no privileged group membership changed and no new credentials were created.
- If attempts come from a session already suspected of compromise, handle under PB-01.""",
    },
    {
        "id": "PB-06",
        "title": "Investigation Reporting Standards",
        "text": """All incident reports must:
1. Separate confirmed facts (proven by logs) from possibilities (suggested but not proven).
2. Cite the evidence record for every factual statement.
3. State uncertainties and missing data explicitly.
4. Use severity levels: none, low, medium, high, critical.
5. Recommend containment proportionate to the evidence; prefer reversible actions when evidence is ambiguous.
Reports are reviewed before being sent to management, Legal, or the affected employee.""",
    },
]
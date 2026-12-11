"""
planner_agent.py - Planner Agent.

Job: turn a request into an investigation plan:
  * which user(s) to investigate
  * which time window to look at
  * which steps to run

A request can be:
  {"alert_id": "ALR-0007"}                         start from an alert
  {"user_id": "USR-1042", "start": "...", "end": "..."}   start from a user
"""
from datetime import datetime, timedelta

from agents import tools


def _day(ts, shift_days):
    d = datetime.strptime(ts[:10], "%Y-%m-%d") + timedelta(days=shift_days)
    return d.strftime("%Y-%m-%d")


def plan(request):
    notes = []
    if "alert_id" in request:
        alerts = tools._query("SELECT * FROM security_alerts WHERE alert_id = ?", (request["alert_id"],))
        if not alerts:
            return {"error": f"Alert {request['alert_id']} not found"}
        alert = alerts[0]
        # Look one day either side of the alert, to catch the run-up and the aftermath
        start = _day(alert["timestamp"], -1) + "T00:00:00Z"
        end = _day(alert["timestamp"], +1) + "T23:59:59Z"
        notes.append(f"Started from {alert['alert_id']} ({alert['alert_type']}, {alert['severity']}).")

        if alert["user_id"]:
            targets = [alert["user_id"]]
        else:
            # Alert about an IP, not a user: who did that IP actually get into?
            events = tools.get_auth_events(source_ip=alert["source_ip"], start=start, end=end)
            attempted = sorted({e["user_id"] for e in events})
            targets = sorted({e["user_id"] for e in events
                              if e["event_type"] == "login" and e["login_status"] == "success"})
            notes.append(f"IP {alert['source_ip']} tried {len(attempted)} account(s): {', '.join(attempted)}.")
            notes.append(f"Successful logins only for: {', '.join(targets) or 'none'}. "
                         "Accounts with failures only are attacked, not compromised.")
            if not targets:
                targets = attempted[:1]
        alert_ids = [alert["alert_id"]]
    else:
        targets = [request["user_id"]]
        start, end = request["start"], request["end"]
        alert_ids = [a["alert_id"] for a in tools.get_alerts(user_id=request["user_id"], start=start, end=end)]
        notes.append(f"Started from user {request['user_id']}; {len(alert_ids)} alert(s) in window.")

    primary = targets[0]
    if len(targets) > 1:
        notes.append(f"Several accounts compromised; investigating {primary} first (MVP: one at a time).")

    return {
        "primary_user": primary,
        "other_users": targets[1:],
        "window": [start, end],
        "alert_ids": alert_ids,
        "steps": ["alert_analysis", "log_investigation", "threat_intel", "risk_assessment",
                  "rag_knowledge", "response", "report", "review"],
        "notes": notes,
    }
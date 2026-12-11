"""
log_investigation_agent.py - Log Investigation Agent, version 1 (no AI yet).

Job: given a user and a time window, look at their logins and what they
did, compare it with what is normal for them, and report:
  * facts      - things the logs prove, each with evidence IDs
  * questions  - things the logs CANNOT prove (for humans / other agents)

Version 1 uses simple, explainable rules. Later, Gemini will read this
structured output and write the narrative - the rules collect the evidence,
the LLM explains it. That split keeps the AI from inventing evidence.

Run from the SentinelAI folder:
    python -m agents.log_investigation_agent USR-1042 2026-11-25T00:00:00Z 2026-11-26T23:59:59Z
"""
import sys
from datetime import datetime, timedelta, timezone

from agents import tools

IST = timezone(timedelta(hours=5, minutes=30))
LARGE_TRANSFER = 100_000_000            # 100 MB
PRIV_ACTIONS = {"role_change_request", "sudo_attempt"}


def _dt(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def investigate(user_id, start, end):
    profile = tools.get_user_profile(user_id)
    if profile is None:
        return {"error": f"Unknown user {user_id}"}
    known_devices = {d["device_id"] for d in profile["devices"]}
    events = tools.get_auth_events(user_id=user_id, start=start, end=end)

    report = {"user_id": user_id, "window": [start, end],
              "baseline": {"home_location": profile["home_location"],
                           "known_devices": sorted(known_devices),
                           "department": profile["department"]},
              "sessions": [], "facts": [], "questions": []}

    def fact(text, ids):
        report["facts"].append({"finding": text, "evidence_ids": ids})

    # --- failed logins (look at the failure reason, not just the count) ---
    fails = [e for e in events if e["event_type"] == "login" and e["login_status"] == "failure"]
    by_reason = {}
    for f in fails:
        by_reason.setdefault(f["failure_reason"], []).append(f)
    for reason, group in by_reason.items():
        ips = sorted({f["source_ip"] for f in group})
        fact(f"{len(group)} failed login(s) with reason '{reason}' from {', '.join(ips)}.",
             [f["event_id"] for f in group])

    # --- each successful login = one session to check ---
    for login in [e for e in events if e["event_type"] == "login" and e["login_status"] == "success"]:
        sid, flags = login["session_id"], []
        local_hour = _dt(login["timestamp"]).astimezone(IST).hour
        if login["location"] != profile["home_location"]:
            flags.append(f"location {login['location']} differs from home {profile['home_location']}")
        if login["device_id"] not in known_devices:
            flags.append(f"device {login['device_id']} is not registered to this user")
        if local_hour < 7 or local_hour >= 22:
            flags.append(f"login at {local_hour:02d}:xx India time (outside usual hours)")
        recent_fails = [f for f in fails if f["source_ip"] == login["source_ip"]
                        and f["failure_reason"] == "invalid_password"
                        and timedelta(0) < _dt(login["timestamp"]) - _dt(f["timestamp"]) <= timedelta(minutes=15)]
        if recent_fails:
            flags.append(f"{len(recent_fails)} wrong-password attempt(s) from same IP in previous 15 min")

        same_session = [e for e in events if e["session_id"] == sid]
        mfa_fail = [e for e in same_session if e["event_type"] == "mfa_challenge" and e["login_status"] == "failure"]
        mfa_ok = [e for e in same_session if e["event_type"] == "mfa_challenge" and e["login_status"] == "success"]
        if mfa_fail and mfa_ok:
            flags.append(f"MFA failed {len(mfa_fail)} time(s) before being approved")
        has_logout = any(e["event_type"] == "logout" for e in same_session)

        session = {"session_id": sid, "login_event": login["event_id"], "time": login["timestamp"],
                   "source_ip": login["source_ip"], "location": login["location"],
                   "device_id": login["device_id"], "login_flags": flags, "activity_flags": []}

        if flags:
            ids = [login["event_id"]] + [f["event_id"] for f in recent_fails] + [e["event_id"] for e in mfa_fail + mfa_ok]
            fact(f"Login {login['event_id']} from {login['source_ip']} ({login['location']}) is unusual: "
                 + "; ".join(flags) + ".", ids)
            if not has_logout:
                fact(f"Session {sid} was never logged out.", [e["event_id"] for e in same_session])
            ti = tools.lookup_indicator(login["source_ip"])
            session["ip_reputation"] = (f"{ti['reputation']} / {ti['threat_category']} / confidence {ti['confidence_score']}"
                                        if ti else "not in threat feed (unknown)")
            # Questions the logs cannot answer
            if "differs from home" in " ".join(flags):
                report["questions"].append(f"Was {user_id} really in {login['location']}? (no travel data in logs)")
            if mfa_ok:
                report["questions"].append(f"How was MFA approved for {login['event_id']}? Logs do not show the method.")

        # --- what happened inside the session ---
        acts = tools.get_session_activity(sid)
        history = tools.get_user_resource_history(user_id, before=login["timestamp"])
        for a in acts:
            aid, res = a["activity_id"], a["resource"]
            if a["action"] in PRIV_ACTIONS:
                session["activity_flags"].append(aid)
                fact(f"{a['action']} on {res} - status {a['status'].upper()}.", [aid])
            elif a["resource_sensitivity"] == "restricted":
                session["activity_flags"].append(aid)
                fact(f"{a['action']} of RESTRICTED resource {res} - status {a['status'].upper()}.", [aid])
            elif (a["bytes_transferred"] or 0) >= LARGE_TRANSFER:
                session["activity_flags"].append(aid)
                fact(f"{a['action']} of {a['bytes_transferred'] / 1e6:.0f} MB ({res}) - status {a['status'].upper()}.", [aid])
            elif flags and res not in history and a["action"] != "app_access":
                session["activity_flags"].append(aid)
                fact(f"First-time access to {res} ({a['resource_sensitivity']}) during an unusual session - "
                     f"status {a['status'].upper()}.", [aid])
            if a["action"] == "file_upload" and a["status"] == "success" and res.startswith("http"):
                domain = res.split("/")[2]
                ti = tools.lookup_indicator(domain)
                rep = f"{ti['reputation']} ({ti['confidence_score']})" if ti else "unknown"
                report["questions"].append(
                    f"What exactly was uploaded to {domain} (reputation: {rep})? Logs show size only, not content.")
        report["sessions"].append(session)

    if not report["facts"]:
        report["facts"].append({"finding": "No unusual logins or activity found in this window.", "evidence_ids": []})
    report["questions"] = list(dict.fromkeys(report["questions"]))   # remove duplicates
    return report


def print_report(r):
    if "error" in r:
        print(r["error"]); return
    print(f"\n=== Log Investigation: {r['user_id']}  ({r['window'][0]} -> {r['window'][1]}) ===")
    b = r["baseline"]
    print(f"Baseline: {b['department']}, home {b['home_location']}, devices {b['known_devices']}")
    print(f"Sessions checked: {len(r['sessions'])}")
    for s in r["sessions"]:
        if s["login_flags"]:
            print(f"  ! {s['session_id']} {s['time']} {s['location']} IP {s['source_ip']} "
                  f"- IP reputation: {s.get('ip_reputation')}")
    print("\nFACTS (proven by logs):")
    for i, f in enumerate(r["facts"], 1):
        print(f"  {i:>2}. {f['finding']}")
        if f["evidence_ids"]:
            print(f"      evidence: {', '.join(f['evidence_ids'])}")
    print("\nOPEN QUESTIONS (logs cannot prove):")
    for q in r["questions"] or ["None"]:
        print(f"   - {q}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python -m agents.log_investigation_agent USER_ID START END")
        sys.exit(1)
    print_report(investigate(*sys.argv[1:]))

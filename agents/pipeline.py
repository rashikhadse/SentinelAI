"""
pipeline.py - runs the agents one after another (a mini version of
what LangGraph will do later):

    Log Investigation  ->  Threat Intelligence  ->  Risk Assessment

Run from the SentinelAI folder:
    python -m agents.pipeline USR-1031 2026-11-20T00:00:00Z 2026-11-20T23:59:59Z
"""
import sys

from agents import log_investigation_agent, risk_agent, threat_intel_agent, tools


def run_investigation(user_id, start, end):
    # 1. Log Investigation Agent
    log_report = log_investigation_agent.investigate(user_id, start, end)
    if "error" in log_report:
        return log_report

    # 2. Collect every IP / external domain from flagged sessions
    indicators = []
    for s in log_report["sessions"]:
        if s["login_flags"] or s["activity_flags"]:
            indicators.append(s["source_ip"])
            for a in tools.get_session_activity(s["session_id"]):
                if a["resource"].startswith("http"):
                    indicators.append(a["resource"].split("/")[2])

    # 3. Threat Intelligence Agent
    ti_results = threat_intel_agent.assess(indicators)

    # 4. Risk Assessment Agent
    risk = risk_agent.assess(log_report, ti_results, start, end)

    return {"user_id": user_id, "window": [start, end], "log_report": log_report,
            "threat_intel": ti_results, "risk": risk}


def print_summary(result):
    if "error" in result:
        print(result["error"]); return
    r = result["risk"]
    print(f"\n=== SentinelAI investigation: {result['user_id']} ===")
    print(f"Classification : {r['classification']}")
    print(f"Severity       : {r['severity'].upper()}  (score {r['score']})")
    print("\nThreat intel:")
    for t in result["threat_intel"] or [{"indicator": "-", "verdict": "nothing to check", "reason": ""}]:
        print(f"  {t['indicator']:<24} {t['verdict'].upper():<10} {t['reason'][:70]}")
    print("\nWhy this score:")
    for x in r["reasons"] or [{"points": 0, "detail": "no risk factors found", "evidence": []}]:
        print(f"  +{x['points']:<3} {x['detail'][:70]}  {x['evidence']}")
    print("\nOpen questions:")
    for q in result["log_report"]["questions"] or ["None"]:
        print(f"  - {q}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python -m agents.pipeline USER_ID START END")
        sys.exit(1)
    print_summary(run_investigation(*sys.argv[1:]))
"""
threat_intel_agent.py - Threat Intelligence Agent (version 1, no AI yet).

Job: for every IP address or domain involved in a suspicious session,
answer "is this known to be bad, known to be ours, or unknown?"

Rules it follows:
  * private 10.x.x.x addresses are our own internal network
  * not in the feed  -> UNKNOWN (never assume "safe")
  * if many different employees use the same IP, it is probably shared
    company infrastructure (like a VPN) - useful context, not proof

Run from the SentinelAI folder:
    python -m agents.threat_intel_agent 203.0.113.77 192.0.2.10 storage-sync.example 10.10.5.10
"""
import sys

from agents import tools


def users_seen_on_ip(ip):
    """How many different employees have logged in from this IP?"""
    rows = tools._query("SELECT COUNT(DISTINCT user_id) AS n FROM auth_logs "
                        "WHERE source_ip = ? AND login_status = 'success'", (ip,))
    return rows[0]["n"]


def assess_indicator(value):
    is_ip = value.replace(".", "").isdigit()
    result = {"indicator": value, "type": "ipv4" if is_ip else "domain"}

    if is_ip and value.startswith("10."):
        result.update(verdict="internal", confidence=None, ti_id=None,
                      reason="Private company network address.")
        return result

    hit = tools.lookup_indicator(value)
    if hit:
        result.update(verdict=hit["reputation"], confidence=hit["confidence_score"],
                      ti_id=hit["indicator_id"], category=hit["threat_category"],
                      reason=f"{hit['source']}: {hit['threat_category']} "
                             f"(updated {hit['last_updated'][:10]}). {hit['notes'] or ''}".strip())
    else:
        result.update(verdict="unknown", confidence=None, ti_id=None,
                      reason="Not in any threat feed. Unknown is NOT the same as safe.")

    if is_ip:
        n = users_seen_on_ip(value)
        result["employees_seen_on_ip"] = n
        if n >= 3:
            result["reason"] += f" Used by {n} different employees - likely shared infrastructure."
    return result


def assess(indicators):
    return [assess_indicator(v) for v in dict.fromkeys(indicators)]


if __name__ == "__main__":
    for r in assess(sys.argv[1:] or ["203.0.113.77", "192.0.2.10"]):
        conf = f" ({r['confidence']})" if r["confidence"] is not None else ""
        print(f"{r['indicator']:<24} {r['verdict'].upper():<11}{conf:<6} {r['reason']}")
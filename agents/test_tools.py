"""
test_tools.py - quick check that every tool works.

Run from the SentinelAI folder:
    python -m agents.test_tools
"""
import sqlite3

from agents import tools

print("1. User profile")
p = tools.get_user_profile("USR-1042")
print(f"   {p['full_name']} | {p['department']} | home: {p['home_location']} | devices: "
      f"{[d['device_id'] for d in p['devices']]}")

print("2. Alerts for USR-1042")
for a in tools.get_alerts(user_id="USR-1042"):
    print(f"   {a['alert_id']}  {a['alert_type']:<30} {a['severity']}")

print("3. Evidence behind alert ALR-0007")
ev = tools.get_alert_evidence("ALR-0007")
print(f"   {len(ev['auth_logs'])} auth events, {len(ev['user_activity'])} activity events")

print("4. Threat intel lookups")
for v in ["203.0.113.77", "192.0.2.10", "10.20.5.5"]:
    hit = tools.lookup_indicator(v)
    print(f"   {v:<15} -> " + (f"{hit['reputation']} ({hit['confidence_score']})" if hit else "not in feed (UNKNOWN)"))

print("5. Past incidents mentioning 'spray'")
for i in tools.search_incidents("spray"):
    print(f"   {i['incident_id']}  {i['incident_type']}")

print("6. Read-only safety test")
try:
    tools._query("DELETE FROM users")
    print("   FAILED - the database allowed a delete!")
except sqlite3.OperationalError as e:
    print(f"   passed - delete was blocked ({e})")

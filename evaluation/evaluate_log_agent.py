"""
evaluate_log_agent.py - score the Log Investigation Agent against the answer key.

The EVALUATOR may read the answer key. The AGENT never does: it only
receives the user ID and time window, exactly like a real analyst.

Run from the SentinelAI folder:
    python -m evaluation.evaluate_log_agent
"""
import json
from pathlib import Path

from agents.log_investigation_agent import investigate

KEY = json.loads((Path(__file__).parent / "evaluation_ground_truth.json").read_text(encoding="utf-8"))

print(f"{'Case':<5}{'Expected':<58}{'Agent flagged?':<16}{'Evidence found'}")
print("-" * 100)
for sc in KEY["scenarios"]:
    report = investigate(sc["focus_user_id"], *sc["time_window_utc"])
    flagged = any(s["login_flags"] or s["activity_flags"] for s in report["sessions"])
    found = {i for f in report["facts"] for i in f["evidence_ids"]}
    expected = set(sc["relevant_evidence_ids"]["auth_logs"] + sc["relevant_evidence_ids"]["user_activity"])
    benign = sc["expected_classification"].startswith("benign")
    hits = len(found & expected)
    print(f"{sc['scenario_id']:<5}{sc['expected_classification']:<58}"
          f"{('YES' if flagged else 'no') + ('  (ok)' if flagged != benign else '  (!)'):<16}"
          f"{hits}/{len(expected)}")

print("\n(ok) = agent's flag matches the answer key; (!) = disagreement worth studying.")
print("Evidence found = how many of the answer key's log records the agent cited.")

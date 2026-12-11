"""
evaluate_pipeline.py - score the full pipeline (Log -> Threat Intel -> Risk)
against the answer key: is the classification right, and is the severity
inside the acceptable range?

Run from the SentinelAI folder:
    python -m evaluation.evaluate_pipeline
"""
import json
from pathlib import Path

from agents.pipeline import run_investigation

KEY = json.loads((Path(__file__).parent / "evaluation_ground_truth.json").read_text(encoding="utf-8"))

correct_class = correct_sev = 0
print(f"{'Case':<5}{'Agent classification':<60}{'Class':<7}{'Severity':<10}{'OK?'}")
print("-" * 90)
for sc in KEY["scenarios"]:
    risk = run_investigation(sc["focus_user_id"], *sc["time_window_utc"])["risk"]
    c_ok = risk["classification"] == sc["expected_classification"]
    s_ok = risk["severity"] in sc["acceptable_severity"]
    correct_class += c_ok
    correct_sev += s_ok
    print(f"{sc['scenario_id']:<5}{risk['classification']:<60}{'ok' if c_ok else 'WRONG':<7}"
          f"{risk['severity']:<10}{'ok' if s_ok else 'WRONG (expected ' + '/'.join(sc['acceptable_severity']) + ')'}")

n = len(KEY["scenarios"])
print(f"\nClassification accuracy: {correct_class}/{n}")
print(f"Severity within range:   {correct_sev}/{n}")
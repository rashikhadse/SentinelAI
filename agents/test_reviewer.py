"""
test_reviewer.py - prove the Reviewer catches mistakes, WITHOUT calling Gemini.

We feed it two hand-written reports about Case 3:
  * a GOOD one  -> should pass
  * a BAD one   -> invents an ID, invents an IP, says admin access was gained,
                   calls the breach confirmed, and gets the severity wrong

Run from the SentinelAI folder:
    python -m agents.test_reviewer
"""
from agents import reviewer_agent
from agents.pipeline import run_investigation
from agents.report_writer import build_evidence

evidence = build_evidence(run_investigation("USR-1042", "2026-11-25T00:00:00Z", "2026-11-26T23:59:59Z"))
login = evidence["facts"][1]["evidence_ids"][0]                       # the attacker's login
acts = [i for f in evidence["facts"] for i in f["evidence_ids"] if i.startswith("ACT-")]

GOOD = f"""## Summary
Likely account compromise with possible data exfiltration. Severity: critical.
## Confirmed facts
- Login from 203.0.113.77 on an unmanaged device [{login}].
- Privilege escalation was attempted and denied [{acts[3]}].
- About 149 MB was uploaded to storage-sync.example [{acts[-1]}].
## Possibilities and open questions
- It is not confirmed what the upload contained.
## Recommended next steps
1. Revoke sessions and lock the account."""

BAD = f"""## Summary
Confirmed data breach. Severity: high.
## Confirmed facts
- Login from 203.0.113.99 [{login}] [AUTH-999999].
- The attacker gained admin access to prod-db-01.
- Customer data was stolen.
## Recommended next steps
1. Lock the account."""

for name, text in [("GOOD report", GOOD), ("BAD report", BAD)]:
    r = reviewer_agent.review(text, evidence)
    print(f"{name}: {'PASSED' if r['passed'] else 'FAILED'}")
    for i in r["issues"]:
        print("   -", i)
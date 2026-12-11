"""
investigate.py - the full investigation, start to finish:

  Log -> Threat Intel -> Risk -> RAG Knowledge -> Gemini report -> Reviewer
                                                        ^            |
                                                        +-- fix once-+  (if the review fails)

Run from the SentinelAI folder:
    python -m agents.investigate USR-1042 2026-11-25T00:00:00Z 2026-11-26T23:59:59Z
"""
import json
import sys

from agents import llm, rag_agent, reviewer_agent
from agents.pipeline import run_investigation
from agents.report_writer import SYSTEM, TEMPLATE, build_evidence

SYSTEM_V2 = SYSTEM + """
8. You may cite the playbooks and past incidents in 'relevant_knowledge' by their IDs,
   e.g. [PB-01] or [INC-2026-002]. Base the recommended next steps on those playbooks.
9. Past incidents are context only - they are NOT evidence about this case."""

FIX_PROMPT = """Your report failed an automatic review. Rewrite it and fix EVERY issue below.
Keep the same four sections and the same rules.

Issues:
{issues}

Your previous report:
{report}

Investigation data (JSON):
{data}"""


def full_investigation(user_id, start, end, verbose=True):
    def say(msg):
        if verbose:
            print(msg)

    say("1/4  Running Log, Threat Intel and Risk agents...")
    result = run_investigation(user_id, start, end)
    if "error" in result:
        return {"error": result["error"]}
    say(f"     -> {result['risk']['classification']} / {result['risk']['severity']}")

    say("2/4  RAG Knowledge Agent: searching playbooks and past incidents...")
    knowledge = rag_agent.knowledge_for_investigation(result)
    evidence = build_evidence(result)
    evidence["relevant_knowledge"] = [
        {"id": k["id"], "kind": k["kind"], "title": k["title"], "text": k["text"]}
        for k in knowledge["playbooks"] + knowledge["similar_incidents"]]
    say("     -> " + ", ".join(f"{k['id']} ({k['title']})" for k in evidence["relevant_knowledge"]))

    say("3/4  Gemini is writing the report...")
    data = json.dumps(evidence, indent=2)
    report = llm.ask_gemini(TEMPLATE.format(data=data), system=SYSTEM_V2, temperature=0.1)

    say("4/4  Reviewer Agent is checking the report...")
    review = reviewer_agent.review(report, evidence)
    attempts = 1
    if not review["passed"]:
        say(f"     -> FAILED: {review['issues']}")
        say("     Asking Gemini to fix the report (1 retry)...")
        report = llm.ask_gemini(FIX_PROMPT.format(issues="\n".join(f"- {i}" for i in review["issues"]),
                                                  report=report, data=data),
                                system=SYSTEM_V2, temperature=0.1)
        review = reviewer_agent.review(report, evidence)
        attempts = 2
    say(f"     -> {'PASSED' if review['passed'] else 'STILL FAILING - needs a human'} "
        f"(citation coverage {review['citation_coverage']:.0%})")

    return {"result": result, "knowledge": knowledge, "report": report,
            "review": review, "attempts": attempts}


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python -m agents.investigate USER_ID START END")
        sys.exit(1)
    try:
        out = full_investigation(*sys.argv[1:])
    except RuntimeError as e:
        print("Setup problem:", e)
        sys.exit(1)
    if "error" in out:
        print(out["error"])
        sys.exit(1)
    print("\n" + "=" * 70 + "\n" + out["report"] + "\n" + "=" * 70)
    r = out["review"]
    print(f"Review: {'PASSED' if r['passed'] else 'FAILED'} after {out['attempts']} attempt(s)")
    for i in r["issues"]:
        print("  issue:", i)
    for w in r["warnings"]:
        print("  warning:", w)
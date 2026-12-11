"""
report_writer.py - the first agent that uses Gemini.

The rule-based agents COLLECT and SCORE the evidence. Gemini only EXPLAINS
it in plain English. It is told to use nothing except the evidence we give
it, to cite evidence IDs, and to keep facts and possibilities apart.
That is how we stop the AI from inventing ("hallucinating") evidence.

Run from the SentinelAI folder:
    python -m agents.report_writer USR-1042 2026-11-25T00:00:00Z 2026-11-26T23:59:59Z
"""
import json
import sys

from agents import llm
from agents.pipeline import run_investigation

SYSTEM = """You are a senior security analyst writing an incident report.
Strict rules:
1. Use ONLY the evidence in the JSON you are given. Never invent events, IPs, files or times.
2. After every factual statement, cite evidence IDs in square brackets, e.g. [AUTH-000335].
3. Keep CONFIRMED FACTS (what the logs prove) separate from POSSIBILITIES (what they suggest).
4. An action with status DENIED did NOT succeed - say "attempted", never "achieved".
5. Do not change the severity or classification you are given.
6. If something is unknown, say it is unknown.
7. Threat-intelligence data is simulated test data."""

TEMPLATE = """Write a short incident report (max 350 words) with these sections:
## Summary  (2-3 sentences, include classification and severity)
## Confirmed facts  (bullet points with evidence IDs)
## Possibilities and open questions
## Recommended next steps  (numbered, most urgent first)

Investigation data (JSON):
{data}"""


def build_evidence(result):
    """Keep only what the AI needs - smaller prompt, less room for confusion."""
    return {
        "user_id": result["user_id"],
        "time_window_utc": result["window"],
        "baseline": result["log_report"]["baseline"],
        "classification": result["risk"]["classification"],
        "severity": result["risk"]["severity"],
        "risk_score": result["risk"]["score"],
        "risk_reasons": result["risk"]["reasons"],
        "facts": result["log_report"]["facts"],
        "open_questions": result["log_report"]["questions"],
        "threat_intel": result["threat_intel"],
    }


def write_report(user_id, start, end):
    result = run_investigation(user_id, start, end)
    if "error" in result:
        return result["error"]
    evidence = build_evidence(result)
    prompt = TEMPLATE.format(data=json.dumps(evidence, indent=2))
    return llm.ask_gemini(prompt, system=SYSTEM, temperature=0.1)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Usage: python -m agents.report_writer USER_ID START END")
        sys.exit(1)
    try:
        print(write_report(*sys.argv[1:]))
    except RuntimeError as e:
        print("Setup problem:", e)
"""
graph.py - SentinelAI as a LangGraph graph.

Each agent is a NODE. The STATE is a shared notebook every node reads from
and writes to. EDGES decide what runs next - including two decisions:

  planner -> alert_analysis -> log_investigation -> threat_intel -> risk
                                                                     |
                                   normal activity? --------> close_case -> END
                                                                     |
                                   otherwise -> rag_knowledge -> response -> report -> review
                                                                                ^         |
                                                                                +- fix ---+  (max 1 retry)
                                                                                          |
                                                                                         END

Run from the SentinelAI folder:
    python -m agents.graph ALR-0007
    python -m agents.graph USR-1031 2026-11-20T00:00:00Z 2026-11-20T23:59:59Z
"""
import json
import sys
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from agents import (alert_analysis_agent, llm, log_investigation_agent, planner_agent, rag_agent,
                    response_agent, reviewer_agent, risk_agent, threat_intel_agent, tools)
from agents.investigate import FIX_PROMPT, SYSTEM_V2
from agents.report_writer import TEMPLATE, build_evidence
from knowledge.playbooks import PLAYBOOKS

MAX_ATTEMPTS = 2


class InvestigationState(TypedDict, total=False):
    request: dict
    plan: dict
    alert_analysis: dict
    log_report: dict
    threat_intel: list
    risk: dict
    knowledge: dict
    response: list
    evidence: dict
    report: str
    review: dict
    attempts: int
    trace: list          # which nodes ran, in order - great for debugging and the UI
    error: str


def _trace(state, name):
    return state.get("trace", []) + [name]


# ---------------- nodes (each one is a small function) ---------------------
def planner_node(state):
    p = planner_agent.plan(state["request"])
    if "error" in p:
        return {"error": p["error"], "trace": _trace(state, "planner")}
    return {"plan": p, "trace": _trace(state, "planner")}


def alert_analysis_node(state):
    return {"alert_analysis": alert_analysis_agent.analyse(state["plan"]),
            "trace": _trace(state, "alert_analysis")}


def log_node(state):
    p = state["plan"]
    return {"log_report": log_investigation_agent.investigate(p["primary_user"], *p["window"]),
            "trace": _trace(state, "log_investigation")}


def threat_intel_node(state):
    indicators = []
    for s in state["log_report"]["sessions"]:
        if s["login_flags"] or s["activity_flags"]:
            indicators.append(s["source_ip"])
            for a in tools.get_session_activity(s["session_id"]):
                if a["resource"].startswith("http"):
                    indicators.append(a["resource"].split("/")[2])
    return {"threat_intel": threat_intel_agent.assess(indicators), "trace": _trace(state, "threat_intel")}


def risk_node(state):
    start, end = state["plan"]["window"]
    return {"risk": risk_agent.assess(state["log_report"], state["threat_intel"], start, end),
            "trace": _trace(state, "risk")}


def close_case_node(state):
    """Normal activity: no need to spend money on an LLM report."""
    p = state["plan"]
    report = (f"## Summary\nNo suspicious activity found for {p['primary_user']} between "
              f"{p['window'][0]} and {p['window'][1]}. Severity: {state['risk']['severity']}.\n"
              "## Confirmed facts\n- All logins matched the user's normal location and devices.\n"
              "## Possibilities and open questions\n- None.\n"
              "## Recommended next steps\n1. No action needed; close the review.")
    return {"report": report, "review": {"passed": True, "issues": [], "warnings": [],
                                         "citation_coverage": 1.0, "ids_cited": []},
            "attempts": 0, "trace": _trace(state, "close_case")}


def rag_node(state):
    result = {"risk": state["risk"], "threat_intel": state["threat_intel"]}
    return {"knowledge": rag_agent.knowledge_for_investigation(result), "trace": _trace(state, "rag_knowledge")}


def response_node(state):
    actions = response_agent.recommend(state["risk"], state["threat_intel"],
                                       state["log_report"], state["knowledge"])
    return {"response": actions, "trace": _trace(state, "response")}


def report_node(state):
    attempts = state.get("attempts", 0) + 1
    if "evidence" in state:
        evidence = state["evidence"]
    else:
        result = {"user_id": state["plan"]["primary_user"], "window": state["plan"]["window"],
                  "log_report": state["log_report"], "risk": state["risk"],
                  "threat_intel": state["threat_intel"]}
        evidence = build_evidence(result)
        k = state["knowledge"]
        knowledge = {d["id"]: {"id": d["id"], "kind": d["kind"], "title": d["title"], "text": d["text"]}
                     for d in k["playbooks"] + k["similar_incidents"]}
        # make sure every playbook the Response Agent mentions is in the evidence too
        for pb in PLAYBOOKS:
            if any(pb["id"] in a["why"] for a in state["response"]):
                knowledge.setdefault(pb["id"], {"id": pb["id"], "kind": "playbook",
                                                "title": pb["title"], "text": pb["text"]})
        evidence["relevant_knowledge"] = list(knowledge.values())
        evidence["recommended_actions"] = state["response"]
        evidence["alert_analysis"] = state["alert_analysis"]

    data = json.dumps(evidence, indent=2)
    if attempts == 1:
        prompt = TEMPLATE.format(data=data) + (
            "\n\nUse 'recommended_actions' for the Recommended next steps section, and mark actions "
            "that need human approval.")
    else:
        prompt = FIX_PROMPT.format(issues="\n".join(f"- {i}" for i in state["review"]["issues"]),
                                   report=state["report"], data=data)
    report = llm.ask_gemini(prompt, system=SYSTEM_V2, temperature=0.1)
    return {"report": report, "evidence": evidence, "attempts": attempts, "trace": _trace(state, "report")}


def review_node(state):
    return {"review": reviewer_agent.review(state["report"], state["evidence"]),
            "trace": _trace(state, "review")}


# ---------------- decisions (conditional edges) ----------------------------
def after_planner(state):
    return "stop" if state.get("error") else "continue"


def after_risk(state):
    return "close_case" if state["risk"]["classification"] == "benign_normal_activity" else "rag_knowledge"


def after_review(state):
    if state["review"]["passed"] or state["attempts"] >= MAX_ATTEMPTS:
        return "done"
    return "fix"


# ---------------- build the graph ------------------------------------------
def build_graph():
    g = StateGraph(InvestigationState)
    g.add_node("planner", planner_node)
    g.add_node("alert_analysis", alert_analysis_node)
    g.add_node("log_investigation", log_node)
    g.add_node("threat_intel", threat_intel_node)
    g.add_node("risk", risk_node)
    g.add_node("close_case", close_case_node)
    g.add_node("rag_knowledge", rag_node)
    g.add_node("response", response_node)
    g.add_node("report", report_node)
    g.add_node("review", review_node)

    g.add_edge(START, "planner")
    g.add_conditional_edges("planner", after_planner, {"continue": "alert_analysis", "stop": END})
    g.add_edge("alert_analysis", "log_investigation")
    g.add_edge("log_investigation", "threat_intel")
    g.add_edge("threat_intel", "risk")
    g.add_conditional_edges("risk", after_risk, {"close_case": "close_case", "rag_knowledge": "rag_knowledge"})
    g.add_edge("close_case", END)
    g.add_edge("rag_knowledge", "response")
    g.add_edge("response", "report")
    g.add_edge("report", "review")
    g.add_conditional_edges("review", after_review, {"fix": "report", "done": END})
    return g.compile()


GRAPH = build_graph()


def run(request):
    return GRAPH.invoke({"request": request, "trace": []})


def request_from_args(args):
    if len(args) == 1:
        return {"alert_id": args[0]}
    if len(args) == 3:
        return {"user_id": args[0], "start": args[1], "end": args[2]}
    return None


if __name__ == "__main__":
    req = request_from_args(sys.argv[1:])
    if req is None:
        print("Usage: python -m agents.graph ALERT_ID\n   or: python -m agents.graph USER_ID START END")
        sys.exit(1)
    try:
        final = run(req)
    except RuntimeError as e:
        print("Setup problem:", e)
        sys.exit(1)
    if final.get("error"):
        print(final["error"]); sys.exit(1)
    print("Route taken :", " -> ".join(final["trace"]))
    print("Plan notes  :", *final["plan"]["notes"], sep="\n  ")
    print("Hypothesis  :", final["alert_analysis"]["hypothesis"])
    print(f"Verdict     : {final['risk']['classification']} / {final['risk']['severity']}")
    print("\n" + "=" * 70 + "\n" + final["report"] + "\n" + "=" * 70)
    r = final["review"]
    print(f"Review: {'PASSED' if r['passed'] else 'FAILED - needs a human'} after {final['attempts']} attempt(s)")
    for i in r["issues"]:
        print("  issue:", i)
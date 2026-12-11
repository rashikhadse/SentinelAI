"""
mcp_server.py - SentinelAI's tools as an MCP server.

MCP (Model Context Protocol) is a standard "plug" for AI tools. Any MCP
client - Claude Desktop, an IDE, LangGraph, your own script - can discover
and call these tools without knowing anything about SQLite.

Same tools as agents/tools.py, same read-only database. The docstrings
matter: the AI reads them to decide which tool to use.

Normally a client starts this server for you. To run it by hand:
    python -m agents.mcp_server
(it will wait silently for a client - press Ctrl+C to stop)
"""
from mcp.server.mcpserver import MCPServer

from agents import tools

server = MCPServer(name="sentinelai-tools",
                   instructions="Read-only access to SentinelAI security logs, alerts, "
                                "simulated threat intelligence and incident knowledge.")


@server.tool()
def get_user_profile(user_id: str) -> dict:
    """Employee profile (department, home location, privileged flag) and registered devices."""
    return tools.get_user_profile(user_id) or {"error": f"unknown user {user_id}"}


@server.tool()
def get_alerts(user_id: str = "", source_ip: str = "", start: str = "", end: str = "") -> list:
    """Security alerts, optionally filtered by user, source IP and UTC time window (ISO 8601)."""
    return tools.get_alerts(user_id or None, source_ip or None, start or None, end or None)


@server.tool()
def get_alert_evidence(alert_id: str) -> dict:
    """The auth-log and user-activity records that a given alert points to."""
    return tools.get_alert_evidence(alert_id)


@server.tool()
def get_auth_events(user_id: str = "", source_ip: str = "", start: str = "", end: str = "") -> list:
    """Login, MFA, logout and password-reset events, oldest first."""
    return tools.get_auth_events(user_id or None, source_ip or None, start or None, end or None)


@server.tool()
def get_session_activity(session_id: str) -> list:
    """Every file, app or admin action performed in one login session."""
    return tools.get_session_activity(session_id)


@server.tool()
def lookup_indicator(value: str) -> dict:
    """Reputation of an IP address, domain or SHA-256 hash from the SIMULATED threat feed.
    'not_found' means unknown - it does NOT mean safe."""
    return tools.lookup_indicator(value) or {"indicator_value": value, "result": "not_found"}


@server.tool()
def search_knowledge(question: str, k: int = 3) -> list:
    """Search incident-response playbooks and past incidents by meaning (RAG)."""
    from agents import rag_agent
    return [{key: r[key] for key in ("id", "kind", "title", "similarity", "text")}
            for r in rag_agent.retrieve(question, k=k)]


if __name__ == "__main__":
    server.run()          # stdio transport: talks through standard input/output
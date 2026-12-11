"""
test_mcp.py - act as an MCP client: start the SentinelAI MCP server,
list its tools, and call two of them.

Run from the SentinelAI folder:
    python -m agents.test_mcp
"""
import asyncio
import json
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters

PROJECT_DIR = Path(__file__).resolve().parent.parent


def show(result):
    for part in result.content:
        text = getattr(part, "text", str(part))
        try:
            text = json.dumps(json.loads(text), indent=2)
        except (ValueError, TypeError):
            pass
        print("   " + text[:600].replace("\n", "\n   "))


async def main():
    server = StdioServerParameters(command=sys.executable, args=["-m", "agents.mcp_server"],
                                   cwd=str(PROJECT_DIR))
    async with Client(server) as client:
        listed = await client.list_tools()
        print(f"Connected. The server offers {len(listed.tools)} tools:")
        for t in listed.tools:
            print(f"  - {t.name}: {(t.description or '').splitlines()[0]}")

        print("\nCalling lookup_indicator('203.0.113.77'):")
        show(await client.call_tool("lookup_indicator", {"value": "203.0.113.77"}))

        print("\nCalling get_alerts(user_id='USR-1023'):")
        result = await client.call_tool("get_alerts", {"user_id": "USR-1023"})
        print(f"   {len(result.content)} result block(s) returned")


if __name__ == "__main__":
    asyncio.run(main())
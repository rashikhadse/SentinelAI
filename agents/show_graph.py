"""
show_graph.py - print the LangGraph structure as a Mermaid diagram.

Run from the SentinelAI folder:
    python -m agents.show_graph
Then paste the output into https://mermaid.live to see the picture.
"""
from agents.graph import GRAPH

print(GRAPH.get_graph().draw_mermaid())
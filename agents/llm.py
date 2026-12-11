"""
llm.py - one small place that talks to Gemini.

Every agent that needs AI calls ask_gemini(). If you ever switch models
(or switch to another provider), you change only this file.

The API key is read from the .env file in the SentinelAI folder.
"""
import os
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash")
_client = None


def get_client():
    global _client
    key = os.getenv("GEMINI_API_KEY")
    if not key or key == "paste-your-key-here":
        raise RuntimeError("No Gemini API key found. Put GEMINI_API_KEY=... in the .env file.")
    if _client is None:
        _client = genai.Client(api_key=key)
    return _client


def ask_gemini(prompt, system=None, temperature=0.2):
    """Send a prompt, get text back. Low temperature = more factual, less creative."""
    response = get_client().models.generate_content(
        model=MODEL,
        contents=prompt,
        config=types.GenerateContentConfig(system_instruction=system, temperature=temperature),
    )
    return response.text
"""
llm.py
------
Thin wrapper around an OpenAI-compatible Chat Completions endpoint.

Groq is OpenAI-compatible, so the same code talks to Groq, OpenAI, or any
other OpenAI-compatible gateway just by changing the base URL / key / model
in the .env file. This is the ONLY file that talks to the network for the LLM,
which keeps the agent logic (agent.py) clean and provider-agnostic.
"""

import os
import re
import json
import time
import requests


class LLMError(RuntimeError):
    pass


class LLMClient:
    """Minimal client for a chat-completions API with tool calling."""

    def __init__(self):
        provider = os.getenv("LLM_PROVIDER", "groq").lower()

        if provider == "groq":
            self.api_key = os.getenv("GROQ_API_KEY", "")
            self.model = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
            self.base_url = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")
        elif provider == "openai":
            self.api_key = os.getenv("OPENAI_API_KEY", "")
            self.model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
            self.base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        else:
            raise LLMError(f"Unknown LLM_PROVIDER: {provider!r} (use 'groq' or 'openai')")

        if not self.api_key:
            raise LLMError(
                f"No API key found for provider '{provider}'. "
                "Copy .env.example to .env and fill in your key."
            )

        self.provider = provider

    def chat(self, messages, tools, temperature=0.2):
        """
        Send one chat-completion request.

        messages : list[dict]  - the running conversation
        tools    : list[dict]  - OpenAI-format tool/function schemas
        returns  : the assistant 'message' object (may contain tool_calls)
        """
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": temperature,
        }
        # gpt-oss models expose their chain-of-thought in a separate field;
        # ask Groq to parse it out so we can log the agent's reasoning.
        if "gpt-oss" in self.model:
            payload["reasoning_format"] = "parsed"

        # Retry on 429 (free-tier token-per-minute limit) with backoff.
        last_err = None
        for attempt in range(5):
            try:
                resp = requests.post(url, headers=headers, json=payload, timeout=120)
            except requests.RequestException as e:
                raise LLMError(f"Network error talking to LLM: {e}") from e

            if resp.status_code == 429:
                wait = _parse_retry_after(resp) or (2 ** attempt + 5)
                print(f"    [rate-limited; waiting {wait:.0f}s and retrying...]")
                time.sleep(wait)
                last_err = resp.text[:300]
                continue

            if resp.status_code != 200:
                raise LLMError(f"LLM API returned {resp.status_code}: {resp.text[:500]}")

            data = resp.json()
            try:
                return data["choices"][0]["message"]
            except (KeyError, IndexError) as e:
                raise LLMError(f"Unexpected LLM response shape: {json.dumps(data)[:500]}") from e

        raise LLMError(f"Still rate-limited after retries. Last response: {last_err}")


def _parse_retry_after(resp):
    """Pull a wait time (seconds) from the 429 response if present."""
    hdr = resp.headers.get("retry-after")
    if hdr:
        try:
            return float(hdr)
        except ValueError:
            pass
    m = re.search(r"try again in ([\d.]+)s", resp.text)
    if m:
        return float(m.group(1)) + 1.0
    return None

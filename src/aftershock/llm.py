"""Thin wrapper around the Claude API that returns schema-validated JSON.

Anything with a `chat_json(system, messages, schema) -> (dict, str)` method can stand in for
`ClaudeLLM` (tests use a fake), so the rest of Aftershock never imports `anthropic` directly.
"""

from __future__ import annotations

import json
from typing import Protocol

import anthropic


class LLMError(Exception):
    pass


class LLM(Protocol):
    def chat_json(self, system: str, messages: list[dict], schema: dict) -> tuple[dict, str]:
        """Return (parsed JSON, raw text). `messages` is a normal user/assistant list."""
        ...


class ClaudeLLM:
    def __init__(self, model: str, effort: str = "high", client: anthropic.Anthropic | None = None):
        self.model = model
        self.effort = effort
        self.client = client or anthropic.Anthropic()
        self.input_tokens = 0
        self.output_tokens = 0

    def chat_json(self, system: str, messages: list[dict], schema: dict) -> tuple[dict, str]:
        output_config = {"effort": self.effort, "format": {"type": "json_schema", "schema": schema}}
        try:
            # Server-side fallback: if the request is declined by a safety classifier, the API
            # re-runs it on a fallback model instead of returning an empty refusal.
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                system=system,
                messages=messages,
                output_config=output_config,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            )
        except anthropic.BadRequestError as e:
            if "fallback" not in str(e).lower():
                raise LLMError(f"Claude API rejected the request: {e.message}") from e
            try:
                response = self.client.messages.create(  # platform without server-side fallbacks
                    model=self.model, max_tokens=16000, system=system, messages=messages,
                    output_config=output_config,
                )
            except anthropic.APIError as e2:
                raise LLMError(f"Claude API error: {e2}") from e2
        except anthropic.AuthenticationError as e:
            raise LLMError("No valid Anthropic credentials. Set ANTHROPIC_API_KEY.") from e
        except anthropic.APIConnectionError as e:
            raise LLMError(f"Could not reach the Claude API: {e}") from e
        except anthropic.APIError as e:  # rate limits, overload, 5xx after the SDK's own retries
            raise LLMError(f"Claude API error: {e}") from e
        except TypeError as e:  # the SDK raises TypeError when no API key / auth method is set
            raise LLMError("No Anthropic credentials found. Set ANTHROPIC_API_KEY.") from e

        self.input_tokens += response.usage.input_tokens
        self.output_tokens += response.usage.output_tokens
        if response.stop_reason == "refusal":
            raise LLMError("Claude declined this request.")
        if response.stop_reason == "max_tokens":
            raise LLMError("Claude's answer was cut off (max_tokens).")
        text = next((b.text for b in response.content if b.type == "text"), "")
        try:
            return json.loads(text), text
        except json.JSONDecodeError as e:
            raise LLMError(f"Claude returned invalid JSON: {e}") from e

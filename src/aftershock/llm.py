"""Thin wrapper around the Claude API that returns schema-validated JSON.

Anything with a `chat_json(system, messages, schema) -> (dict, str)` method can stand in for
`ClaudeLLM` (tests use a fake), so the rest of Aftershock never imports `anthropic` directly.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Protocol

import anthropic

MAX_TOKENS = 32_000  # room for adaptive thinking plus the rule; streamed, so no request timeout


class LLMError(Exception):
    """The LLM could not be used (credentials, network, refusal...). Retry the advisory later."""


class LLMFormatError(LLMError):
    """The LLM answered, but the answer was unusable (invalid JSON, cut off). Worth another round."""


class LLM(Protocol):
    def chat_json(self, system: str, messages: list[dict], schema: dict) -> tuple[dict, str]:
        """Return (parsed JSON, raw text). `messages` is a normal user/assistant list."""
        ...


def _final(stream_cm) -> object:
    with stream_cm as stream:
        return stream.get_final_message()


class ClaudeLLM:
    def __init__(self, model: str, effort: str = "high", client: anthropic.Anthropic | None = None):
        self.model = model
        self.effort = effort
        self.client = client or anthropic.Anthropic()
        self.input_tokens = 0
        self.output_tokens = 0
        self.cache_read_tokens = 0
        self.cache_write_tokens = 0
        self.models: Counter[str] = Counter()  # which model actually served each request

    def _request(self, system: str, messages: list[dict], schema: dict):
        output_config = {"effort": self.effort, "format": {"type": "json_schema", "schema": schema}}
        # Automatic prompt caching: repair rounds resend the same advisory + files, so everything
        # up to the last message is read from cache at a fraction of the price.
        common = dict(model=self.model, max_tokens=MAX_TOKENS, system=system, messages=messages,
                      output_config=output_config, cache_control={"type": "ephemeral"})
        try:
            # Server-side fallback: if the request is declined by a safety classifier, the API
            # re-runs it on a fallback model instead of returning an empty refusal.
            return _final(self.client.beta.messages.stream(
                **common, betas=["server-side-fallback-2026-07-01"], fallbacks="default"))
        except anthropic.BadRequestError as e:
            if "fallback" not in str(e).lower():
                raise
            return _final(self.client.messages.stream(**common))  # platform without fallbacks

    def _count(self, response) -> None:
        """Add up billed tokens. With a server-side fallback, top-level usage covers only the attempt
        that answered; `usage.iterations` lists every billed attempt (with its own model)."""
        usage = response.usage
        items = getattr(usage, "iterations", None) or [usage]
        for it in items:
            self.input_tokens += getattr(it, "input_tokens", 0) or 0
            self.output_tokens += getattr(it, "output_tokens", 0) or 0
            self.cache_read_tokens += getattr(it, "cache_read_input_tokens", 0) or 0
            self.cache_write_tokens += getattr(it, "cache_creation_input_tokens", 0) or 0
        self.models[str(getattr(response, "model", None) or self.model)] += 1

    def chat_json(self, system: str, messages: list[dict], schema: dict) -> tuple[dict, str]:
        try:
            response = self._request(system, messages, schema)
        except anthropic.AuthenticationError as e:
            raise LLMError("No valid Anthropic credentials. Set ANTHROPIC_API_KEY.") from e
        except anthropic.BadRequestError as e:
            raise LLMError(f"Claude API rejected the request: {e.message}") from e
        except anthropic.APIConnectionError as e:
            raise LLMError(f"Could not reach the Claude API: {e}") from e
        except anthropic.APIError as e:  # rate limits, overload, 5xx after the SDK's own retries
            raise LLMError(f"Claude API error: {e}") from e
        except TypeError as e:  # the SDK raises TypeError when no API key / auth method is set
            raise LLMError("No Anthropic credentials found. Set ANTHROPIC_API_KEY.") from e

        self._count(response)
        stop = response.stop_reason
        if stop == "refusal":
            raise LLMError("Claude declined this request.")
        if stop == "model_context_window_exceeded":
            raise LLMError("The advisory and fix are too large for the model's context window.")
        if stop == "max_tokens":
            raise LLMFormatError("the answer was cut off (max_tokens)")
        if stop not in ("end_turn", "stop_sequence"):
            raise LLMError(f"Unexpected stop reason from Claude: {stop}")
        text = next((b.text for b in response.content if b.type == "text"), "")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as e:
            raise LLMFormatError(f"invalid JSON ({e})") from e
        if not isinstance(data, dict):
            raise LLMFormatError("the JSON answer is not an object")
        return data, text

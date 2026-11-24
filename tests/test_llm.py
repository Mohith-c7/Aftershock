from types import SimpleNamespace

import pytest

from aftershock.llm import ClaudeLLM, LLMError


def _response(text="{}", stop="end_turn"):
    return SimpleNamespace(
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
        stop_reason=stop, usage=SimpleNamespace(input_tokens=10, output_tokens=5),
    )


class StubClient:
    def __init__(self, resp):
        self.kwargs = None
        create = lambda **kw: (setattr(self, "kwargs", kw), resp)[1]  # noqa: E731
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=create))


def test_returns_parsed_json_and_counts_tokens():
    client = StubClient(_response('{"rule_yaml": "rules: []"}'))
    llm = ClaudeLLM("claude-opus-5-5", client=client)
    data, raw = llm.chat_json("sys", [{"role": "user", "content": "hi"}], {"type": "object"})
    assert data == {"rule_yaml": "rules: []"}
    assert llm.input_tokens == 10 and llm.output_tokens == 5
    kw = client.kwargs
    assert kw["model"] == "claude-opus-5-5"
    assert kw["output_config"]["format"]["type"] == "json_schema"
    assert kw["fallbacks"] == "default" and "server-side-fallback-2026-07-01" in kw["betas"]


@pytest.mark.parametrize("stop", ["refusal", "max_tokens"])
def test_bad_stop_reasons_raise(stop):
    llm = ClaudeLLM("m", client=StubClient(_response("{}", stop)))
    with pytest.raises(LLMError):
        llm.chat_json("s", [{"role": "user", "content": "x"}], {})


def test_invalid_json_raises():
    llm = ClaudeLLM("m", client=StubClient(_response("not json")))
    with pytest.raises(LLMError):
        llm.chat_json("s", [{"role": "user", "content": "x"}], {})

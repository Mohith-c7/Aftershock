from types import SimpleNamespace

import pytest

from aftershock.llm import ClaudeLLM, LLMError


def _response(text="{}", stop="end_turn"):
    return SimpleNamespace(
        content=[SimpleNamespace(type="thinking", thinking=""), SimpleNamespace(type="text", text=text)],
        stop_reason=stop, usage=SimpleNamespace(input_tokens=10, output_tokens=5),
    )


class _Stream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.resp


class StubClient:
    def __init__(self, resp):
        self.kwargs = None
        stream = lambda **kw: (setattr(self, "kwargs", kw), _Stream(resp))[1]  # noqa: E731
        self.beta = SimpleNamespace(messages=SimpleNamespace(stream=stream))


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


def test_unusable_answers_are_format_errors():
    from aftershock.llm import LLMFormatError

    for resp in (_response("not json"), _response("[1, 2]"), _response("{}", "max_tokens")):
        with pytest.raises(LLMFormatError):
            ClaudeLLM("m", client=StubClient(resp)).chat_json("s", [{"role": "user", "content": "x"}], {})


def test_refusal_is_not_a_format_error():
    from aftershock.llm import LLMFormatError

    with pytest.raises(LLMError) as exc:
        ClaudeLLM("m", client=StubClient(_response("{}", "refusal"))).chat_json("s", [], {})
    assert not isinstance(exc.value, LLMFormatError)

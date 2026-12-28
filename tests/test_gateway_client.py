import io
import json
import socket
import ssl
import subprocess
import sys
import urllib.error
import zipfile
from dataclasses import dataclass
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))

import kubetee_gateway_client as gateway
from skill_tools import package_skills, validate_repository
from sync_gateway_client import COPY_RELATIVE_PATHS, synchronize

REPO_ROOT = Path(__file__).resolve().parents[1]
OFFICIAL_MODELS = "https://llm.kubetee.ai/v1/models"
OFFICIAL_COMPLETIONS = "https://llm.kubetee.ai/v1/chat/completions"
SKILL_NAMES = (
    "kubetee-gateway-quickstart",
    "kubetee-model-discovery",
    "kubetee-request-troubleshooting",
)
HOSTILE_SECRET = "another-secret"
JSON_PASSWORD = "json-password"
REDACTION = "[REDACTED]"


class FakeResponse(io.BytesIO):
    def __init__(self, body, status=200, headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}


@dataclass
class Call:
    request: object
    timeout: float
    context: ssl.SSLContext


class FakeTransport:
    def __init__(self):
        self.replies = {}
        self.calls = []

    def add(self, url, body=b"{}", *, status=200, headers=None, exception=None):
        response = exception or FakeResponse(body, status, headers)
        self.replies.setdefault(url, []).append(response)

    def add_json(self, url, payload, *, status=200, headers=None):
        self.add(url, json.dumps(payload).encode(), status=status, headers=headers)

    def __call__(self, request, timeout, context):
        self.calls.append(Call(request, timeout, context))
        assert self.replies.get(request.full_url), f"unexpected request: {request.full_url}"
        response = self.replies[request.full_url].pop(0)
        if isinstance(response, BaseException):
            raise response
        return response


def make_client(transport, **kwargs):
    return gateway.GatewayClient("unit-test-key", transport=transport, **kwargs)


def model_payload(*model_ids):
    return {"object": "list", "data": [{"id": model_id} for model_id in model_ids]}


def completion_payload(**overrides):
    payload = {
        "id": "chatcmpl-synthetic",
        "object": "chat.completion",
        "created": 123,
        "model": "body-backup-name",
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": "synthetic answer"},
                "finish_reason": "stop",
            }
        ],
        "usage": {
            "prompt_tokens": 7,
            "completion_tokens": 9,
            "total_tokens": 16,
            "prompt_tokens_details": {"cached_tokens": 4},
            "completion_tokens_details": {"reasoning_tokens": 3},
        },
        "private_server_field": "must-not-escape",
    }
    payload.update(overrides)
    return payload


def test_models_uses_exact_openai_route_and_returns_scoped_ids_without_selecting_one():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-b", "model-a"))

    result = make_client(transport).list_models()

    assert result["operation"] == "models"
    assert result["model_ids"] == ["model-b", "model-a"]
    assert "selected_model" not in result
    call = transport.calls[0]
    assert call.request.get_method() == "GET"
    assert call.request.full_url == OFFICIAL_MODELS
    assert call.request.get_header("Authorization") == "Bearer unit-test-key"
    assert call.request.data is None
    assert call.context.minimum_version == ssl.TLSVersion.TLSv1_3


@pytest.mark.parametrize(
    "payload",
    [
        [],
        {"object": "wrong", "data": []},
        {"object": "list", "data": {}},
        {"object": "list", "data": [{"id": ""}]},
        {"object": "list", "data": [{"name": "missing-id"}]},
    ],
)
def test_models_rejects_malformed_discovery_contract(payload):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, payload)

    with pytest.raises(gateway.ResponseError):
        make_client(transport).list_models()


def test_model_and_request_identity_values_are_preserved_without_redaction():
    openrouter_model = "openai/gpt-4o-mini"
    secret_shaped_model = "api_key=ExactCaseSensitiveModel"
    response_id = "Bearer ExactCaseSensitiveRequestID"
    call_id = "Bearer ExactCaseSensitiveCallID"
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload(openrouter_model, secret_shaped_model))
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(id=response_id, model=secret_shaped_model),
        headers={"x-litellm-call-id": call_id},
    )
    client = make_client(transport)

    models = client.list_models()
    completion = client.complete(secret_shaped_model)

    assert models["model_ids"] == [openrouter_model, secret_shaped_model]
    assert models["call_id"] == "unknown"
    assert completion["requested_model"] == secret_shaped_model
    assert completion["response_model"] == secret_shaped_model
    assert completion["response_id"] == response_id
    assert completion["call_id"] == call_id


@pytest.mark.parametrize(
    "model_id",
    [
        None,
        7,
        "",
        "   ",
        " leading-space",
        "trailing-space ",
        "x" * 513,
        "control\u0000model",
        "bidi\u202emodel",
    ],
)
def test_models_rejects_unusable_ids_instead_of_normalizing_them(model_id):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload(model_id))

    with pytest.raises(gateway.ResponseError):
        make_client(transport).list_models()


def test_completion_is_explicit_synthetic_probe_with_allowlisted_metadata_and_usage():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(),
        headers={
            "x-litellm-call-id": "call-synthetic",
            "x-litellm-model-id": "actual-scoped-model",
            "x-litellm-model-name": "actual-display-name",
            "x-litellm-model-api-base": (
                "https://user:password@synthetic.invalid:8443/backend?api_key=do-not-show#secret"
            ),
            "authorization": "Bearer must-not-escape",
            "set-cookie": "must-not-escape",
        },
    )

    result = make_client(transport).complete("requested-model")

    request = transport.calls[0].request
    body = json.loads(request.data)
    assert request.get_method() == "POST"
    assert request.full_url == OFFICIAL_COMPLETIONS
    assert body == {
        "model": "requested-model",
        "messages": [{"role": "user", "content": gateway.SYNTHETIC_PROMPT}],
        "max_tokens": gateway.DEFAULT_PROBE_MAX_TOKENS,
        "stream": False,
    }
    assert result["requested_model"] == "requested-model"
    assert result["actual_model"] == "actual-scoped-model"
    assert result["actual_model_name"] == "actual-display-name"
    assert result["call_id"] == "call-synthetic"
    assert result["model_api_base"] == "https://synthetic.invalid:8443/backend"
    assert result["usage"] == {
        "prompt_tokens": 7,
        "completion_tokens": 9,
        "total_tokens": 16,
        "cached_tokens": 4,
        "reasoning_tokens": 3,
    }
    assert result["content_present"] is True
    assert result["finish_reason"] == "stop"
    assert result["response_id"] == "chatcmpl-synthetic"
    assert result["created"] == 123
    assert "content" not in result
    serialized = json.dumps(result)
    assert "synthetic answer" not in serialized
    assert "private_server_field" not in serialized
    assert "must-not-escape" not in serialized
    assert "password" not in serialized
    assert "api_key" not in serialized


def test_completion_content_and_reasoning_require_explicit_opt_in():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_COMPLETIONS, completion_payload())
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(
            choices=[
                {
                    "message": {
                        "content": "visible answer",
                        "reasoning_content": "visible reasoning",
                    },
                    "finish_reason": "stop",
                }
            ]
        ),
    )
    client = make_client(transport)

    hidden = client.complete("model", show_content=False)
    shown = client.complete("model", show_content=True)

    assert "content" not in hidden
    assert "reasoning_content" not in hidden
    assert shown["content"] == "visible answer"
    assert shown["reasoning_content"] == "visible reasoning"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        completion_payload(object="not-a-chat-completion"),
        completion_payload(choices=None),
        completion_payload(choices=[]),
        completion_payload(choices={}),
        completion_payload(choices=[None]),
        completion_payload(choices=[{"finish_reason": "stop"}]),
        completion_payload(
            choices=[{"delta": {"content": "wrong-shape"}, "finish_reason": "stop"}]
        ),
        completion_payload(choices=[{"message": None, "finish_reason": "stop"}]),
        completion_payload(choices=[{"message": {"content": "missing finish"}}]),
        completion_payload(choices=[{"message": {"content": "bad finish"}, "finish_reason": 7}]),
        completion_payload(choices=[{"message": {}, "finish_reason": "stop"}]),
        completion_payload(choices=[{"message": {"content": []}, "finish_reason": "stop"}]),
        completion_payload(
            choices=[
                {
                    "message": {"content": "", "reasoning_content": {}},
                    "finish_reason": "stop",
                }
            ]
        ),
        completion_payload(
            choices=[
                {"message": {"content": "first"}, "finish_reason": "stop"},
                "malformed-sibling",
            ]
        ),
        completion_payload(usage=[]),
        completion_payload(usage={"total_tokens": "16"}),
        completion_payload(usage={"prompt_tokens": True}),
        completion_payload(usage={"prompt_tokens_details": []}),
        completion_payload(usage={"completion_tokens_details": "bad"}),
    ],
    ids=[
        "empty-object",
        "wrong-object",
        "null-choices",
        "empty-choices",
        "object-choices",
        "null-choice",
        "missing-message",
        "stream-delta-in-nonstream",
        "null-message",
        "missing-finish-reason",
        "numeric-finish-reason",
        "missing-content",
        "list-content",
        "object-reasoning",
        "malformed-sibling-choice",
        "list-usage",
        "string-usage-total",
        "boolean-usage-token",
        "list-prompt-details",
        "string-completion-details",
    ],
)
def test_completion_rejects_malformed_2xx_chat_completion_objects(payload):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_COMPLETIONS, payload)

    with pytest.raises(gateway.ResponseError):
        make_client(transport).complete("model")


@pytest.mark.parametrize("operation", ["models", "complete"])
@pytest.mark.parametrize(
    "invalid_number",
    [b"NaN", b"Infinity", b"-Infinity", b"1e9999", None],
    ids=["nan", "positive-infinity", "negative-infinity", "overflow", "duplicate-member"],
)
def test_success_json_rejects_nonstandard_numbers_and_duplicate_members(operation, invalid_number):
    transport = FakeTransport()
    payload = model_payload("model") if operation == "models" else completion_payload()
    body = json.dumps(payload, separators=(",", ":")).encode()[:-1]
    if invalid_number is None:
        secret_key = "api_key=do-not-echo"
        body += f',"{secret_key}":1,"{secret_key}":2'.encode()
    else:
        secret_key = None
        body += b',"ignored":' + invalid_number
    transport.add(operation_url(operation), body + b"}")

    with pytest.raises(gateway.ResponseError) as caught:
        invoke_operation(make_client(transport), operation)

    if secret_key is not None:
        assert secret_key not in str(caught.value)
        assert "do-not-echo" not in str(caught.value)


@pytest.mark.parametrize("created", [False, True, -1, 1.5, "123", None])
def test_completion_rejects_created_values_that_are_not_nonnegative_integers(created):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_COMPLETIONS, completion_payload(created=created))

    with pytest.raises(gateway.ResponseError, match="created"):
        make_client(transport).complete("model")


def test_completion_accepts_missing_and_zero_created_timestamps():
    transport = FakeTransport()
    missing = completion_payload()
    missing.pop("created")
    transport.add_json(OFFICIAL_COMPLETIONS, missing)
    transport.add_json(OFFICIAL_COMPLETIONS, completion_payload(created=0))

    results = [make_client(transport).complete("model") for _ in range(2)]

    assert [result["created"] for result in results] == [None, 0]
    assert all(result["ok"] for result in results)


def test_completion_accepts_typed_empty_content_reasoning_and_null_finish_reason():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(
            choices=[
                {
                    "message": {"content": None, "reasoning_content": None},
                    "finish_reason": None,
                }
            ],
            usage=None,
        ),
    )

    result = make_client(transport).complete("model")

    assert result["ok"] is True
    assert result["content_empty"] is True
    assert result["content_present"] is False
    assert result["reasoning_present"] is False
    assert result["finish_reason"] is None
    assert result["usage"]["total_tokens"] is None


@pytest.mark.parametrize(
    "api_base,expected",
    [
        (
            "https://alice:***@10.20.30.40:8443/backend?api_key=do-not-show#fragment",
            "https://10.20.30.40:8443/backend",
        ),
        (
            "https://alice:***@[2001:db8::1]:8443/backend?query=do-not-show",
            "https://[2001:db8::1]:8443/backend",
        ),
        ("https://alice:synthetic-credential/backend", "unknown"),
        ("https://alice:***@backend.invalid:bad/path", "unknown"),
        ("https://alice:***@backend.invalid:99999/path#do-not-show", "unknown"),
        ("https://alice:***@[2001:db8::1/path?query=do-not-show", "unknown"),
        (" https://backend.invalid/path", "unknown"),
        ("https://backend.invalid/path ", "unknown"),
        ("https://backend.invalid/arbitrary white space", "unknown"),
        ("https://backend.invalid/arbitrary\twhite\tspace", "unknown"),
        ("https://backend.invalid/arbitrary\u00a0white\u00a0space", "unknown"),
        ("not a URL", "unknown"),
        ("https:///missing-host", "unknown"),
        ("https://backend.invalid" + chr(92) + "@alice.invalid/path", "unknown"),
    ],
)
def test_model_api_base_preserves_valid_origins_and_fails_closed_otherwise(api_base, expected):
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(),
        headers={"x-litellm-model-api-base": api_base},
    )

    result = make_client(transport).complete("model")

    assert result["model_api_base"] == expected
    assert "alice" not in result["model_api_base"]
    assert "***" not in result["model_api_base"]
    assert "do-not-show" not in result["model_api_base"]


def test_model_api_base_uses_diagnostic_secret_redaction_after_url_scrubbing():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(),
        headers={
            "x-litellm-model-api-base": (
                f"https://backend.invalid/backend?api_key={HOSTILE_SECRET}#password={JSON_PASSWORD}"
            )
        },
    )

    result = make_client(transport).complete("model")

    assert result["model_api_base"] == "https://backend.invalid/backend"
    assert HOSTILE_SECRET not in json.dumps(result)
    assert JSON_PASSWORD not in json.dumps(result)


def test_model_api_base_redacts_labelled_secrets_left_in_a_valid_path():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(),
        headers={
            "x-litellm-model-api-base": (
                f"https://backend.invalid/api_key={HOSTILE_SECRET}/password={JSON_PASSWORD}"
            )
        },
    )

    result = make_client(transport).complete("model")

    assert result["model_api_base"] == "https://backend.invalid/api_key=[REDACTED]"
    assert HOSTILE_SECRET not in json.dumps(result)
    assert JSON_PASSWORD not in json.dumps(result)


def test_actual_model_requires_primary_id_and_preserves_corroborating_name_identity():
    model_name = "api_key=ExactCaseSensitiveModelName"
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(model="body-must-not-win"),
        headers={"x-litellm-model-name": model_name},
    )

    result = make_client(transport).complete("requested-model")

    assert result["requested_model"] == "requested-model"
    assert result["actual_model"] == "unknown"
    assert result["actual_model_name"] == model_name
    assert result["response_model"] == "body-must-not-win"


def test_primary_model_id_wins_over_exact_corroborating_name_and_body_model():
    model_name = "Bearer ExactCaseSensitiveModelName"
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(model="body-must-not-win"),
        headers={
            "x-litellm-model-id": "actual-scoped-model",
            "x-litellm-model-name": model_name,
        },
    )

    result = make_client(transport).complete("requested-model")

    assert result["actual_model"] == "actual-scoped-model"
    assert result["actual_model_name"] == model_name
    assert result["response_model"] == "body-must-not-win"


def test_actual_model_is_unknown_when_routing_headers_are_missing_despite_body_model():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_COMPLETIONS, completion_payload(model="body-only-model"))

    result = make_client(transport).complete("requested-model")

    assert result["actual_model"] == "unknown"
    assert result["actual_model_name"] == "unknown"
    assert result["call_id"] == "unknown"
    assert result["model_api_base"] == "unknown"


def test_successful_finish_reason_is_sanitized_and_bounded_like_diagnostics():
    hostile_reason = (
        "stop"
        + chr(10)
        + f'{{"api_key":"{HOSTILE_SECRET}","password":"{JSON_PASSWORD}"}} '
        + "x" * 600
    )
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(
            choices=[{"message": {"content": "synthetic answer"}, "finish_reason": hostile_reason}]
        ),
    )

    result = make_client(transport).complete("model")
    serialized = json.dumps(result)

    assert result["ok"] is True
    assert len(result["finish_reason"]) == 512
    assert result["finish_reason"].startswith(
        'stop {"api_key":"[REDACTED]","password":"[REDACTED]"}'
    )
    assert result["finish_reason"] != hostile_reason
    assert hostile_reason not in serialized
    assert HOSTILE_SECRET not in serialized
    assert JSON_PASSWORD not in serialized
    assert "\\\\n" not in result["finish_reason"]


def test_missing_usage_fields_remain_unknown_and_reasoning_is_not_subtracted():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(usage={"completion_tokens": 9, "completion_tokens_details": {}}),
    )

    usage = make_client(transport).complete("model")["usage"]

    assert usage == {
        "prompt_tokens": None,
        "completion_tokens": 9,
        "total_tokens": None,
        "cached_tokens": None,
        "reasoning_tokens": None,
    }


@pytest.mark.parametrize("model", [None, "", "   ", "bad\nmodel"])
def test_completion_rejects_missing_or_unsafe_explicit_model_without_inference(model):
    transport = FakeTransport()
    client = make_client(transport)

    with pytest.raises(gateway.UsageError):
        client.complete(model)

    assert transport.calls == []


class ChunkedResponse(FakeResponse):
    def __init__(self, chunks):
        super().__init__(b"".join(chunks), headers={"content-type": "text/event-stream"})
        self.chunks = list(chunks)

    def read(self, size=-1):
        return self.chunks.pop(0) if self.chunks else b""

    read1 = read


def sse_response(chunks):
    return ChunkedResponse(chunks)


def fed_transport(chunks, headers=None):
    transport = FakeTransport()
    response = sse_response(chunks)
    response.headers.update(headers or {})
    transport.replies[OFFICIAL_COMPLETIONS] = [response]
    return transport


def test_stream_uses_incremental_sse_parsing_for_fragmentation_reasoning_usage_and_done():
    chunks = [
        b'data: {"choices":[{"delta":{"content":"hel',
        b'lo"},"index":0}]}\n',
        b'\ndata: {"choices":[{"delta":{"reasoning_content":"think"}}]}\n\n',
        b'data: {"choices":[],"usage":{"prompt_tokens":2,"completion_tokens":5,',
        b'"total_tokens":7,"completion_tokens_details":{"reasoning_tokens":5}}}\n\n',
        b"data: [DO",
        b"NE]\n\n",
    ]
    transport = fed_transport(chunks)
    times = iter([1.0, 1.1, 1.2, 1.3, 1.4, 1.5] + [2.0] * 100)
    client = make_client(transport, clock=lambda: next(times))

    result = client.stream("stream-model")

    # Seven chunks were read, but two deltas are too few to tell how they were delivered.
    assert result["stream_classification"] == "INCONCLUSIVE"
    assert result["arrival_bursts"] == 7
    assert result["event_count"] == 4
    assert result["delta_count"] == 2
    assert result["done_seen"] is True
    assert result["premature_eof"] is False
    assert result["usage"]["completion_tokens"] == 5
    assert result["usage"]["reasoning_tokens"] == 5
    assert len(result["batch_times"]) == 7
    assert len(result["event_times"]) == 4
    assert len(result["delta_times"]) == 2
    assert "content" not in result
    assert "reasoning_content" not in result
    body = json.loads(transport.calls[0].request.data)
    assert body["model"] == "stream-model"
    assert body["max_tokens"] == gateway.DEFAULT_PROBE_MAX_TOKENS
    assert body["stream"] is True
    assert body["stream_options"] == {"include_usage": True}


@pytest.mark.parametrize(
    "chunks,event_total,delta_total,total_tokens",
    [
        (
            [
                (
                    b'data: {"choices":[{"delta":{"content":"cr-ok",'
                    b'"reasoning_content":"cr-think"}}]}\r\r'
                    b'data: {"choices":[],"usage":{"total_tokens":3}}\r\r'
                    b"data: [DONE]\r\r"
                )
            ],
            3,
            1,
            3,
        ),
        (
            [
                b'data: {"choices":[{"delta":{"content":"split-ok"}}]}\r\n\r',
                b'\ndata: {"choices":[{"delta":{"reasoning_content":"split-think"}}]}\r',
                b'\n\r\ndata: {"choices":[],"usage":{"total_tokens":4}}\r\n\r',
                b"\ndata: [DONE]\r\n\r",
                b"\n",
            ],
            4,
            2,
            4,
        ),
    ],
    ids=["cr-only", "terminal-cr-split-between-crlf-chunks"],
)
def test_stream_accepts_cr_lf_crlf_framing_with_full_event_metrics(
    chunks, event_total, delta_total, total_tokens
):
    transport = fed_transport(chunks)

    result = make_client(transport, clock=lambda: 1.0).stream("model", show_content=True)

    assert result["ok"] is True
    assert result["done_seen"] is True
    assert result["event_count"] == event_total
    assert result["delta_count"] == delta_total
    assert len(result["event_times"]) == event_total
    assert len(result["delta_times"]) == delta_total
    assert len(result["batch_times"]) == len(chunks)
    assert result["reasoning_content"] in {"cr-think", "split-think"}
    assert result["usage"]["total_tokens"] == total_tokens


def test_stream_eof_discards_unterminated_content_reasoning_and_usage_event():
    transport = fed_transport(
        [
            (
                b'data: {"choices":[{"delta":{"content":"eof-content",'
                b'"reasoning_content":"eof-reasoning"}}],'
                b'"usage":{"total_tokens":6}}'
            )
        ]
    )

    result = make_client(transport, clock=lambda: 1.0).stream("model", show_content=True)

    assert result["ok"] is False
    assert result["done_seen"] is False
    assert result["premature_eof"] is True
    assert result["content"] == ""
    assert result["reasoning_content"] == ""
    assert result["usage"]["total_tokens"] is None
    assert result["event_count"] == 0
    assert result["delta_count"] == 0
    assert result["malformed_event_count"] == 0
    assert result["event_times"] == []
    assert result["delta_times"] == []


def test_stream_eof_rejects_unterminated_done_without_accepting_request():
    transport = fed_transport(
        [
            b'data: {"choices":[{"delta":{"content":"before-done"}}]}\n\n',
            b"data: [DONE]",
        ]
    )

    result = make_client(transport, clock=lambda: 1.0).stream("model", show_content=True)

    assert result["ok"] is False
    assert result["done_seen"] is False
    assert result["premature_eof"] is True
    assert result["content"] == "before-done"
    assert result["event_count"] == 1
    assert result["delta_count"] == 1
    assert len(result["batch_times"]) == 2
    assert len(result["event_times"]) == 1
    assert len(result["delta_times"]) == 1


def test_stream_accepts_exactly_one_initial_utf8_bom():
    transport = fed_transport([b"\xef", b"\xbb\xbfdata: [DONE]\n\n"])

    result = make_client(transport).stream("model")

    assert result["ok"] is True
    assert result["done_seen"] is True
    assert result["premature_eof"] is False


@pytest.mark.parametrize(
    "chunks,expected_malformed",
    [
        ([b"\xef\xbb\xbf\xef\xbb\xbfdata: [DONE]\n\n"], 0),
        ([b"\xef\xbb\xbfdata: [DONE]\xef\xbb\xbf\n\n"], 1),
    ],
    ids=["second-initial-bom", "bom-inside-done-data"],
)
def test_stream_rejects_a_second_bom_without_recognizing_done(chunks, expected_malformed):
    result = make_client(fed_transport(chunks)).stream("model")

    assert result["ok"] is False
    assert result["done_seen"] is False
    assert result["premature_eof"] is True
    assert result["malformed_event_count"] == expected_malformed


def test_stream_rejects_invalid_utf8_instead_of_replacing_bytes():
    transport = fed_transport([b"data: \xff\n\ndata: [DONE]\n\n"])

    with pytest.raises(gateway.ResponseError, match="UTF-8"):
        make_client(transport).stream("model")


def test_stream_preserves_secret_shaped_requested_model_exactly():
    model = "Bearer ExactStreamModel"
    transport = fed_transport([b"data: [DONE]\n\n"])

    result = make_client(transport).stream(model)

    assert result["requested_model"] == model
    assert json.loads(transport.calls[0].request.data)["model"] == model


def test_stream_content_is_only_shown_on_request():
    chunks = [
        (
            b'data: {"choices":[{"delta":{"content":"answer",'
            b'"reasoning_content":"reason"}}]}\n\ndata: [DONE]\n\n'
        )
    ]
    transport = fed_transport(chunks)
    client = make_client(transport, clock=lambda: 1.0)

    shown = client.stream("model", show_content=True)

    assert shown["content"] == "answer"
    assert shown["reasoning_content"] == "reason"


@pytest.mark.parametrize(
    "invalid_member",
    [
        b'"ignored":NaN',
        b'"ignored":Infinity',
        b'"ignored":-Infinity',
        b'"ignored":1e9999',
        b'"ignored":1,"ignored":2',
    ],
    ids=["nan", "positive-infinity", "negative-infinity", "overflow", "duplicate-member"],
)
def test_stream_rejects_nonstandard_json_numbers_and_duplicate_members(invalid_member):
    body = b"data: {" + invalid_member + b',"choices":[]}\n\ndata: [DONE]\n\n'

    result = make_client(fed_transport([body])).stream("model")

    assert result["ok"] is False
    assert result["done_seen"] is True
    assert result["premature_eof"] is False
    assert result["malformed_event_count"] == 1
    assert result["event_count"] == 2


@pytest.mark.parametrize(
    "chunk",
    [
        {"choices": None},
        {"choices": {}},
        {"choices": [None]},
        {"choices": [{"delta": None}]},
        {"choices": [{"delta": []}]},
        {"choices": [{"delta": {"content": 7}}]},
        {"choices": [{"delta": {"content": False}}]},
        {"choices": [{"delta": {"reasoning_content": {}}}]},
        {"choices": [{"delta": {}, "finish_reason": 7}]},
        {"choices": [], "usage": []},
        {"choices": [], "usage": {"total_tokens": True}},
        {"choices": [], "usage": {"total_tokens": -1}},
        {"choices": [], "usage": {"prompt_tokens": 1.5}},
        {"choices": [], "usage": {"prompt_tokens_details": []}},
        {"choices": [], "usage": {"completion_tokens_details": {"reasoning_tokens": "3"}}},
        {"choices": [], "created": False},
        {"choices": [], "created": -1},
        {"choices": [], "created": 1.5},
    ],
)
def test_stream_rejects_malformed_chunk_choice_delta_usage_and_created_shapes(chunk):
    event = json.dumps(chunk, separators=(",", ":")).encode()
    body = b"data: " + event + b"\n\ndata: [DONE]\n\n"

    result = make_client(fed_transport([body])).stream("model")

    assert result["ok"] is False
    assert result["done_seen"] is True
    assert result["premature_eof"] is False
    assert result["malformed_event_count"] == 1
    assert result["event_count"] == 2


def test_stream_accepts_heartbeats_typed_empty_delta_and_usage_only_chunks():
    body = (
        b"data: {}\n\n"
        b'data: {"created":0,"choices":[{"delta":{"content":null,'
        b'"reasoning_content":null},"finish_reason":null}]}\n\n'
        b'data: {"usage":{"total_tokens":7}}\n\n'
        b"data: [DONE]\n\n"
    )

    result = make_client(fed_transport([body])).stream("model")

    assert result["ok"] is True
    assert result["done_seen"] is True
    assert result["delta_count"] == 0
    assert result["usage"]["total_tokens"] == 7
    assert result["malformed_event_count"] == 0


def test_one_arrival_burst_is_inconclusive_not_buffered_proof():
    transport = fed_transport(
        [b'data: {"choices":[{"delta":{"content":"a"}}]}\n\ndata: [DONE]\n\n']
    )

    result = make_client(transport, clock=lambda: 3.0).stream("model")

    assert result["arrival_bursts"] == 1
    assert result["stream_classification"] == "INCONCLUSIVE"


def test_stream_premature_eof_is_explicit_even_with_usage_only_chunk():
    transport = fed_transport([b'data: {"choices":[],"usage":{"total_tokens":2}}\n\n'])

    result = make_client(transport).stream("model")

    assert result["done_seen"] is False
    assert result["premature_eof"] is True
    assert result["usage"]["total_tokens"] == 2


def test_stream_rejects_missing_model_without_network():
    transport = FakeTransport()

    with pytest.raises(gateway.UsageError):
        make_client(transport).stream("")

    assert transport.calls == []


def add_health_and_models(transport, *, health_status=200, model_status=200):
    for name in ("liveness", "readiness"):
        transport.add_json(
            f"https://llm.kubetee.ai/health/{name}",
            {"status": "ok"} if health_status == 200 else {"error": {"message": "down"}},
            status=health_status,
        )
    transport.add_json(
        OFFICIAL_MODELS,
        model_payload("scoped-model")
        if model_status == 200
        else {"error": {"type": "authentication_error", "message": "bad key"}},
        status=model_status,
    )


def test_diagnose_defaults_to_health_plus_models_and_never_inference():
    transport = FakeTransport()
    add_health_and_models(transport)

    result = make_client(transport).diagnose()

    assert [call.request.full_url for call in transport.calls] == [
        "https://llm.kubetee.ai/health/liveness",
        "https://llm.kubetee.ai/health/readiness",
        OFFICIAL_MODELS,
    ]
    assert all(call.request.get_method() == "GET" for call in transport.calls)
    assert all(call.request.data is None for call in transport.calls)
    assert result["ok"] is True
    assert result["discovery_proven"] is True
    assert result["inference_attempted"] is False


def test_health_success_does_not_overstate_models_and_health_failure_does_not_hide_discovery():
    health_only = FakeTransport()
    add_health_and_models(health_only, model_status=401)
    bad_health = FakeTransport()
    add_health_and_models(bad_health, health_status=503)

    no_discovery = make_client(health_only).diagnose()
    discovery = make_client(bad_health).diagnose()

    assert no_discovery["ok"] is False
    assert no_discovery["discovery_proven"] is False
    assert no_discovery["checks"][0]["ok"] is True
    assert no_discovery["checks"][2]["error"]["category"] == "authentication"
    assert discovery["ok"] is False
    assert discovery["discovery_proven"] is True
    assert discovery["checks"][0]["error"]["category"] == "server"
    assert discovery["checks"][2]["ok"] is True


@pytest.mark.parametrize(
    "status,category",
    [
        (401, "authentication"),
        (403, "permission"),
        (400, "invalid_request"),
        (404, "not_found"),
        (422, "invalid_request"),
        (500, "server"),
        (503, "server"),
        (302, "redirect_rejected"),
    ],
)
def test_http_failures_are_classified_without_retry(status, category):
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_MODELS,
        {"error": {"type": "synthetic_type", "code": "synthetic_code", "message": "failure"}},
        status=status,
    )

    with pytest.raises(gateway.RequestError) as caught:
        make_client(transport).list_models()

    assert caught.value.as_dict()["category"] == category
    assert caught.value.as_dict()["http_status"] == status
    assert caught.value.as_dict()["type"] == "synthetic_type"
    assert caught.value.as_dict()["code"] == "synthetic_code"
    assert len(transport.calls) == 1


@pytest.mark.parametrize(
    "error,expected",
    [
        ({"type": "rate_limit_error", "message": "slow down"}, "cooldown"),
        ({"code": "too_many_requests", "message": "try later"}, "cooldown"),
        ({"type": "budget_exceeded", "message": "budget spent"}, "budget_exhausted"),
        ({"code": "insufficient_quota", "message": "quota exhausted"}, "budget_exhausted"),
        ({"type": "other", "message": "unclassified"}, "cooldown"),
    ],
)
def test_429_distinguishes_cooldown_from_budget_using_error_body(error, expected):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, {"error": error}, status=429)

    with pytest.raises(gateway.RequestError) as caught:
        make_client(transport).list_models()

    assert caught.value.as_dict()["category"] == expected
    assert len(transport.calls) == 1


def test_timeout_is_separate_from_server_failure_and_never_retried():
    transport = FakeTransport()
    transport.add(OFFICIAL_MODELS, exception=TimeoutError("synthetic timeout"))

    with pytest.raises(gateway.RequestError) as caught:
        make_client(transport).list_models()

    assert caught.value.as_dict()["category"] == "timeout"
    assert caught.value.as_dict()["http_status"] is None
    assert len(transport.calls) == 1


class BodyErrorResponse(FakeResponse):
    def __init__(self, first_chunk, error):
        super().__init__(b"")
        self.chunks = [first_chunk]
        self.error = error
        self.closed_by_client = False

    def read(self, size: int | None = -1):
        if self.chunks:
            return self.chunks.pop(0)
        raise self.error

    read1 = read

    def close(self):
        self.closed_by_client = True
        super().close()


class ResponseWrapper:
    def __init__(self, response):
        self.response = response

    def __getattr__(self, name):
        return getattr(self.response, name)


class CloseErrorResponse(ResponseWrapper):
    def close(self):
        self.response.close()
        raise OSError("synthetic close failure")


class StatusErrorResponse(ResponseWrapper):
    @property
    def status(self):
        raise OSError("synthetic status failure")


def operation_url(operation):
    return OFFICIAL_MODELS if operation == "models" else OFFICIAL_COMPLETIONS


def healthy_response(operation):
    if operation == "models":
        return FakeResponse(json.dumps(model_payload("healthy-model")).encode())
    if operation == "complete":
        return FakeResponse(json.dumps(completion_payload()).encode())
    return sse_response(
        [
            (
                b'data: {"choices":[{"delta":{"content":"ok",'
                b'"reasoning_content":"think"}}]}\n\n'
                b'data: {"choices":[],"usage":{"total_tokens":1}}\n\n'
                b"data: [DONE]\n\n"
            )
        ]
    )


def add_healthy_response(transport, operation):
    response = healthy_response(operation)
    transport.replies[operation_url(operation)] = [response]
    return response


def invoke_operation(client, operation, **kwargs):
    if operation == "models":
        return client.list_models()
    return getattr(client, operation)("model", **kwargs)


@pytest.mark.parametrize("operation", ["models", "complete", "stream"])
@pytest.mark.parametrize(
    "error,category",
    [
        (TimeoutError("synthetic read timeout"), "timeout"),
        (socket.timeout("synthetic socket read timeout"), "timeout"),  # noqa: UP041
        (urllib.error.URLError("synthetic HTTP read failure"), "transport"),
        (OSError("synthetic EOF read failure"), "transport"),
    ],
)
def test_body_read_failures_have_one_timeout_transport_mapping_without_retry(
    operation, error, category
):
    transport = FakeTransport()
    first_chunk = (
        b'data: {"choices":[{"delta":{"content":"partial"}}]}\n\n'
        if operation == "stream"
        else b'{"partial":'
    )
    response = BodyErrorResponse(first_chunk, error)
    transport.replies[operation_url(operation)] = [response]
    client = make_client(transport)

    with pytest.raises(gateway.RequestError) as caught:
        invoke_operation(client, operation)

    assert caught.value.category == category
    assert caught.value.as_dict()["retry_attempted"] is False
    assert len(transport.calls) == 1
    assert response.closed_by_client is True


@pytest.mark.parametrize("operation", ["models", "complete", "stream"])
def test_healthy_body_reads_still_return_parsed_results(operation):
    transport = FakeTransport()
    add_healthy_response(transport, operation)

    result = invoke_operation(make_client(transport), operation, show_content=True)

    assert result["ok"] is True
    assert result["operation"] == operation
    if operation == "models":
        assert result["model_ids"] == ["healthy-model"]
    elif operation == "complete":
        assert result["content"] == "synthetic answer"
    else:
        assert result["content"] == "ok"
        assert result["reasoning_content"] == "think"
        assert result["done_seen"] is True


@pytest.mark.parametrize("operation", ["models", "complete", "stream"])
def test_response_close_failures_are_transport_errors(operation):
    transport = FakeTransport()
    transport.replies[operation_url(operation)] = [CloseErrorResponse(healthy_response(operation))]

    with pytest.raises(gateway.RequestError) as caught:
        invoke_operation(make_client(transport), operation)

    assert caught.value.category == "transport"
    assert len(transport.calls) == 1


@pytest.mark.parametrize("operation", ["models", "complete", "stream"])
def test_response_status_failures_are_transport_errors(operation):
    transport = FakeTransport()
    transport.replies[operation_url(operation)] = [StatusErrorResponse(healthy_response(operation))]

    with pytest.raises(gateway.RequestError) as caught:
        invoke_operation(make_client(transport), operation)

    assert caught.value.category == "transport"
    assert len(transport.calls) == 1


def test_empty_200_content_reports_reasoning_and_finish_reason():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS,
        completion_payload(
            choices=[
                {
                    "message": {"content": "", "reasoning_content": "reason only"},
                    "finish_reason": "length",
                }
            ]
        ),
    )

    result = make_client(transport).complete("model")

    assert result["content_present"] is False
    assert result["content_empty"] is True
    assert result["reasoning_present"] is True
    assert result["finish_reason"] == "length"


@pytest.mark.parametrize(
    "base_url",
    [
        "http://llm.kubetee.ai/v1",
        "https://other.example/v1",
        "https://user:pass@llm.kubetee.ai/v1",
        "https://llm.kubetee.ai/v1?key=secret",
        "https://llm.kubetee.ai/v1?",
        "https://llm.kubetee.ai/v1#fragment",
        "https://llm.kubetee.ai/v1#",
        "https://llm.kubetee.ai/v1/v1",
        "https://llm.kubetee.ai/",
        "file:///v1",
    ],
)
def test_nonofficial_or_ambiguous_base_urls_fail_closed(base_url):
    transport = FakeTransport()

    with pytest.raises(gateway.ConfigError):
        make_client(transport, base_url=base_url)

    assert transport.calls == []


def test_custom_base_requires_opt_in_and_never_contacts_a_remote_https_host():
    transport = FakeTransport()
    transport.add_json("https://localhost:8443/v1/models", model_payload("dev-model"))

    refused = gateway.main(
        ["models"],
        environ={"KUBETEE_API_KEY": "unit-test-key", "KUBETEE_BASE_URL": "https://localhost/v1"},
        transport=transport,
        stdout=io.StringIO(),
    )
    remote = gateway.main(
        ["models", "--base-url", "https://gateway.synthetic.invalid/v1", "--allow-custom-base"],
        environ={"KUBETEE_API_KEY": "unit-test-key"},
        transport=transport,
        stdout=io.StringIO(),
    )

    assert refused == 2
    assert remote == 2
    assert transport.calls == []

    accepted = gateway.main(
        ["models", "--base-url", "https://localhost:8443/v1", "--allow-custom-base"],
        environ={"KUBETEE_API_KEY": "unit-test-key"},
        transport=transport,
        stdout=io.StringIO(),
    )

    assert accepted == 0
    assert len(transport.calls) == 1
    assert transport.calls[0].request.full_url == "https://localhost:8443/v1/models"


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize(
    "host",
    ["remote.synthetic.invalid", "127.0.0.1.evil.invalid", "0.0.0.0", "[::2]"],
)
def test_custom_non_loopback_bases_are_rejected_before_transport(scheme, host):
    transport = FakeTransport()

    with pytest.raises(gateway.ConfigError):
        make_client(
            transport,
            base_url=f"{scheme}://{host}/v1",
            allow_custom_base=True,
        )

    assert transport.calls == []


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("host", ["localhost", "127.0.0.1", "127.0.0.2", "[::1]"])
def test_loopback_bases_are_allowed_only_for_explicit_custom_development(scheme, host):
    base_url = f"{scheme}://{host}:8080/v1"
    transport = FakeTransport()
    transport.add_json(f"{base_url}/models", model_payload("dev-model"))

    result = make_client(transport, base_url=base_url, allow_custom_base=True).list_models()

    assert result["model_ids"] == ["dev-model"]


def test_repeated_discovery_is_not_cached_or_shared_across_keys():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("first-scope-model"))
    transport.add_json(OFFICIAL_MODELS, model_payload("first-scope-model-new"))
    transport.add_json(OFFICIAL_MODELS, model_payload("second-scope-model"))
    first = gateway.GatewayClient("first-credential", transport=transport)
    second = gateway.GatewayClient("second-credential", transport=transport)

    assert first.list_models()["model_ids"] == ["first-scope-model"]
    assert first.list_models()["model_ids"] == ["first-scope-model-new"]
    assert second.list_models()["model_ids"] == ["second-scope-model"]
    assert [call.request.get_header("Authorization") for call in transport.calls] == [
        "Bearer first-credential",
        "Bearer first-credential",
        "Bearer second-credential",
    ]


@pytest.mark.parametrize(
    "credential",
    [
        "your-api-key",
        "YOUR-API-KEY",
        "your_api_key",
        "your-kubetee-api-key",
        "placeholder",
        "PLACEHOLDER",
        "changeme",
        "master-key",
        "sk-1234",
        "sk-1234 default",
        "<your-api-key>",
        "<KUBETEE_API_KEY>",
        "<key>",
    ],
)
def test_obvious_placeholder_credentials_are_rejected_before_any_request(credential):
    transport = FakeTransport()

    with pytest.raises(gateway.ConfigError):
        gateway.GatewayClient(credential, transport=transport)

    assert transport.calls == []


def test_nonplaceholder_key_text_is_accepted_without_inferring_its_privileges():
    credentials = [
        "unit-test-key",
        "sk-synthetic-not-a-placeholder",
        "master-key-but-not-the-exact-placeholder",
        "api-key-shaped-client-credential",
    ]
    for credential in credentials:
        transport = FakeTransport()
        transport.add_json(OFFICIAL_MODELS, model_payload("client-scoped-model"))

        result = gateway.GatewayClient(credential, transport=transport).list_models()

        assert result["model_ids"] == ["client-scoped-model"]
        assert transport.calls[0].request.get_header("Authorization") == f"Bearer {credential}"


def test_missing_environment_key_is_rejected_without_network_or_secret_output():
    transport = FakeTransport()
    output = io.StringIO()

    status = gateway.main(["models"], environ={}, transport=transport, stdout=output)

    assert status == 2
    assert transport.calls == []
    payload = json.loads(output.getvalue())
    assert payload["error"]["category"] == "configuration"
    assert "KUBETEE_API_KEY" in payload["error"]["message"]


def test_cli_requires_explicit_model_and_never_chooses_from_models():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("would-be-first-model"))
    output = io.StringIO()

    status = gateway.main(
        ["complete"], environ={"KUBETEE_API_KEY": "key"}, transport=transport, stdout=output
    )

    assert status == 2
    assert transport.calls == []
    assert "would-be-first-model" not in output.getvalue()


@pytest.mark.parametrize(
    "message,expected",
    [
        ("Authorization: Bearer another-secret", "Authorization: Bearer [REDACTED]"),
        ("authorization=another-secret", "authorization=[REDACTED]"),
        ("Bearer another-secret", "Bearer [REDACTED]"),
        ("bearer:another-secret", "bearer:[REDACTED]"),
        ("access_token = another-secret", "access_token = [REDACTED]"),
        ("secret:another-secret", "secret:[REDACTED]"),
        ("password = another-secret", "password = [REDACTED]"),
        ("api-key=another-secret", "api-key=[REDACTED]"),
        (
            '{"api_key": "***","password":"***"}',
            '{"api_key": "[REDACTED]","password":"[REDACTED]"}',
        ),
        ('{"authorization":"***"}', '{"authorization":"[REDACTED]"}'),
        ('{"bearer": "***"}', '{"bearer": "[REDACTED]"}'),
        (
            '{"access_token":"***","secret":"***"}',
            '{"access_token":"[REDACTED]","secret":"[REDACTED]"}',
        ),
        (f"password = '{HOSTILE_SECRET}'", f"password = '{REDACTION}'"),
    ],
)
def test_safe_redacts_every_labelled_secret_form_but_preserves_the_label(message, expected):
    message = message.replace("***", HOSTILE_SECRET)
    sanitized = make_client(FakeTransport())._safe(message)

    assert sanitized == expected
    assert HOSTILE_SECRET not in sanitized
    assert json.loads('{"value":' + json.dumps(sanitized) + "}")["value"] == sanitized


def test_safe_redaction_remains_bounded_for_long_server_messages():
    message = '{"api_key":"another-secret"} ' + "x" * 600

    sanitized = make_client(FakeTransport())._safe(message)

    assert len(sanitized) == 512
    assert sanitized.startswith('{"api_key":"[REDACTED]"}')
    assert HOSTILE_SECRET not in sanitized


def test_safe_redacts_the_whole_bounded_message_before_final_truncation():
    synthetic_key = "sk-confident-" + "x" * 96 + "-3456"
    message = '{"password":"' + "p" * 700 + '"}' + " " * 250 + '{"api_key":"' + synthetic_key + '"}'

    sanitized = make_client(FakeTransport())._safe(message)

    assert len(sanitized) <= 512
    assert "sk-confident" not in sanitized
    assert "3456" not in sanitized
    assert '{"api_key":"[REDACTED]"}' in sanitized


def test_cli_outputs_one_compact_json_object_and_redacts_hostile_server_text():
    transport = FakeTransport()
    secret = "unit-test-key"
    hostile = (
        "Authorization: Bearer *** unit-test-key\n"
        f'{{"api_key":"{HOSTILE_SECRET}","password":"{JSON_PASSWORD}"}}\n'
        "api_key=third-secret \u202e forged\u0000status"
    )
    transport.add_json(
        OFFICIAL_MODELS,
        {"error": {"message": hostile, "type": "denied\u202etype"}},
        status=403,
    )
    output = io.StringIO()

    status = gateway.main(
        ["models"], environ={"KUBETEE_API_KEY": secret}, transport=transport, stdout=output
    )

    rendered = output.getvalue()
    assert status == 1
    assert rendered.endswith("\n") and rendered.count("\n") == 1
    assert "\t" not in rendered
    assert secret not in rendered
    assert HOSTILE_SECRET not in rendered
    assert JSON_PASSWORD not in rendered
    assert "third-secret" not in rendered
    assert "\u202e" not in rendered
    assert "\\u202e" not in rendered
    assert "\\u0000" not in rendered
    assert "Traceback" not in rendered
    parsed = json.loads(rendered)
    assert parsed["ok"] is False
    assert parsed["error"]["category"] == "permission"


def test_oversized_non_stream_response_is_bounded_and_rejected():
    transport = FakeTransport()
    transport.add(OFFICIAL_MODELS, b"x" * (gateway.MAX_RESPONSE_BYTES + 1))

    with pytest.raises(gateway.ResponseError):
        make_client(transport).list_models()

    assert len(transport.calls) == 1


def test_client_source_has_no_shell_execution_or_forbidden_routes():
    source = (REPO_ROOT / "shared" / "kubetee_gateway_client.py").read_text(encoding="utf-8")

    assert "subprocess" not in source
    assert "os.system" not in source
    for route in ("/model/info", "/model_group/info", "/public/v1/model_hub"):
        assert route not in source


def test_all_packaged_clients_are_exact_copies_of_the_shared_client():
    canonical = (REPO_ROOT / "shared" / "kubetee_gateway_client.py").read_bytes()

    for relative in COPY_RELATIVE_PATHS:
        assert (REPO_ROOT / relative).read_bytes() == canonical, relative
    assert synchronize(REPO_ROOT) == ()


def test_sync_default_detects_mismatch_without_writing_and_write_repairs(tmp_path):
    canonical = tmp_path / "shared" / "kubetee_gateway_client.py"
    canonical.parent.mkdir(parents=True)
    canonical.write_bytes(b"canonical\n")
    destinations = [tmp_path / relative for relative in COPY_RELATIVE_PATHS]
    for destination in destinations:
        destination.parent.mkdir(parents=True)
        destination.write_bytes(b"stale\n")

    before = [path.stat().st_mtime_ns for path in destinations]
    errors = synchronize(tmp_path)
    after = [path.stat().st_mtime_ns for path in destinations]

    assert errors and len(errors) == len(destinations)
    assert after == before
    assert all(path.read_bytes() == b"stale\n" for path in destinations)
    assert synchronize(tmp_path, write=True) == ()
    assert all(path.read_bytes() == b"canonical\n" for path in destinations)
    assert synchronize(tmp_path) == ()


def test_sync_cli_defaults_to_validation_and_requires_explicit_write(tmp_path):
    script = REPO_ROOT / "scripts" / "sync_gateway_client.py"
    checked = subprocess.run(
        [sys.executable, str(script), "--root", str(tmp_path)],
        text=True,
        capture_output=True,
        check=False,
    )

    assert checked.returncode == 1
    assert "missing" in checked.stderr
    assert not (tmp_path / "shared" / "kubetee_gateway_client.py").exists()


def test_three_real_skills_validate_and_package_byte_identically_with_root_skill_md(tmp_path):
    for name in SKILL_NAMES:
        assert [skill.name for skill in validate_repository(REPO_ROOT, name)] == [name]
        first_result = package_skills(REPO_ROOT, tmp_path / "first" / name, name)[0]
        second_result = package_skills(REPO_ROOT, tmp_path / "second" / name, name)[0]

        assert first_result.path.name == f"{name}.zip"
        assert first_result.path.read_bytes() == second_result.path.read_bytes()
        assert first_result.sha256 == second_result.sha256
        with zipfile.ZipFile(first_result.path) as archive:
            assert archive.namelist() == ["SKILL.md", "scripts/kubetee_gateway.py"]
            assert (
                archive.read("SKILL.md") == (REPO_ROOT / "skills" / name / "SKILL.md").read_bytes()
            )
            assert (
                archive.read("scripts/kubetee_gateway.py")
                == (REPO_ROOT / "shared" / "kubetee_gateway_client.py").read_bytes()
            )


def test_skill_documents_are_concise_client_only_and_have_required_metadata():
    import yaml

    for name in SKILL_NAMES:
        document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        frontmatter = yaml.safe_load(document.split("---", 2)[1])
        assert len(document.splitlines()) < 150
        assert frontmatter["name"] == name
        assert len(frontmatter["description"]) <= 1024
        assert frontmatter["license"] == "PolyForm-Shield-1.0.0"
        assert frontmatter["compatibility"]
        version = "0.2.2" if name == "kubetee-model-discovery" else "0.2.1"
        assert frontmatter["metadata"] == {"author": "KubeTEE-AI", "version": version}
        assert frontmatter["allowed-tools"] == "Read, Glob, Grep"
        assert [grant.split(":", 1)[0] for grant in frontmatter["permissions"]] == [
            "environment",
            "network",
        ]
        assert "KUBETEE_API_KEY" in document
        assert "scripts/kubetee_gateway.py" in document
        for route in ("/model/info", "/model_group/info", "/v1/v1", "/public/v1/model_hub"):
            assert route not in document


@pytest.mark.parametrize("name", ["kubetee-gateway-quickstart", "kubetee-model-discovery"])
def test_discovery_docs_require_service_owner_access_for_empty_or_missing_scope(name):
    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")

    assert (
        "If `model_ids` is empty or the required scoped ID is missing, "
        "request access from the service owner"
    ) in document
    assert "arbitrary fallback" in document


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_custom_base_docs_limit_http_and_https_to_loopback(name):
    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")

    assert "Custom HTTP and HTTPS bases are restricted to loopback hosts" in document


def test_troubleshooting_category_reference_describes_json_not_a_local_path():
    document = (REPO_ROOT / "skills" / "kubetee-request-troubleshooting" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    assert "Use the JSON `error` object's `category`," in document
    assert "JSON `error.category`" not in document


def test_compatibility_matrix_uses_the_actual_attestation_package_version():
    import yaml

    attestation = (
        REPO_ROOT / "skills" / "kubetee-attestation-verification" / "SKILL.md"
    ).read_text(encoding="utf-8")
    frontmatter = yaml.safe_load(attestation.split("---", 2)[1])
    version = frontmatter["metadata"]["version"]
    compatibility = (REPO_ROOT / "docs" / "COMPATIBILITY.md").read_text(encoding="utf-8")

    assert f"| `kubetee-attestation-verification` | {version} |" in compatibility
    assert "| `kubetee-attestation-verification` | 0.1.0 |" not in compatibility


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_compatibility_matrix_lists_each_gateway_skill_version(name):
    import yaml

    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    version = yaml.safe_load(document.split("---", 2)[1])["metadata"]["version"]
    compatibility = (REPO_ROOT / "docs" / "COMPATIBILITY.md").read_text(encoding="utf-8")

    assert f"| `{name}` | {version} |" in compatibility
    # The released version stays listed as what the Hub serves.
    assert f"| `{name}` | 0.1.0 |" in compatibility


def test_the_review_procedure_checks_the_folders_ci_checks():
    review = (REPO_ROOT / "docs" / "REVIEW.md").read_text(encoding="utf-8")
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    for command in ("ruff check", "ruff format --check", "compileall -q"):
        assert f"{command} scripts shared tests" in workflow
        assert f"{command} scripts shared tests" in review


def test_readme_says_where_to_get_the_skills_and_what_the_hub_archives_hold():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    assert "https://llm.kubetee.ai/public/skill_hub" in readme
    assert "https://kubetee.ai/SKILL.md" in readme
    assert "`.claude-plugin/plugin.json`" in readme and "`skills/<name>/`" in readme
    assert "Published ZIPs place `SKILL.md` at the archive root" not in readme


# --- end-to-end findings: probe cap, real arrival bursts, public metadata ---

OFFICIAL_CATALOG = "https://llm.kubetee.ai/public/model_hub"


def probe_reply(content, *, reasoning=None, finish_reason="stop"):
    message = {"role": "assistant", "content": content}
    if reasoning is not None:
        message["reasoning_content"] = reasoning
    return {
        "id": "response-id",
        "object": "chat.completion",
        "model": "body-model",
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
    }


def test_probe_cap_leaves_room_for_reasoning_and_is_bounded():
    assert gateway.DEFAULT_PROBE_MAX_TOKENS >= 256
    assert gateway.DEFAULT_PROBE_MAX_TOKENS <= gateway.MAX_PROBE_MAX_TOKENS <= 4096


@pytest.mark.parametrize("operation", ["complete", "stream"])
def test_max_tokens_option_sets_the_probe_cap(operation):
    transport = FakeTransport()
    if operation == "complete":
        transport.add_json(OFFICIAL_COMPLETIONS, probe_reply("OK"))
    else:
        transport.replies[OFFICIAL_COMPLETIONS] = [sse_response([b"data: [DONE]\n\n"])]
    output = io.StringIO()

    status = gateway.main(
        [operation, "--model", "model", "--max-tokens", "64"],
        environ={"KUBETEE_API_KEY": "unit-test-key"},
        transport=transport,
        stdout=output,
    )

    assert status == 0
    assert json.loads(transport.calls[0].request.data)["max_tokens"] == 64


@pytest.mark.parametrize("value", ["0", "-1", str(gateway.MAX_PROBE_MAX_TOKENS + 1), "1.5", "many"])
@pytest.mark.parametrize("operation", ["complete", "stream"])
def test_max_tokens_outside_the_bound_is_refused_before_any_request(operation, value):
    transport = FakeTransport()
    output = io.StringIO()

    status = gateway.main(
        [operation, "--model", "model", "--max-tokens", value],
        environ={"KUBETEE_API_KEY": "unit-test-key"},
        transport=transport,
        stdout=output,
    )

    assert status == 2
    assert json.loads(output.getvalue())["error"]["category"] == "usage"
    assert transport.calls == []


@pytest.mark.parametrize("value", [True, 0, 2.0, "8", gateway.MAX_PROBE_MAX_TOKENS + 1])
def test_max_tokens_argument_is_validated_by_the_client_too(value):
    transport = FakeTransport()

    with pytest.raises(gateway.UsageError):
        make_client(transport).complete("model", max_tokens=value)
    assert transport.calls == []


def test_complete_reports_a_cap_spent_on_reasoning_before_any_answer():
    transport = FakeTransport()
    transport.add_json(
        OFFICIAL_COMPLETIONS, probe_reply("", reasoning="thinking", finish_reason="length")
    )
    transport.add_json(OFFICIAL_COMPLETIONS, probe_reply("OK", reasoning="thinking"))
    client = make_client(transport)

    spent = client.complete("model")
    answered = client.complete("model")

    assert spent["cap_reached_before_answer"] is True
    assert spent["content_empty"] is True and spent["reasoning_present"] is True
    assert answered["cap_reached_before_answer"] is False
    assert answered["content_present"] is True


def test_stream_reports_finish_reason_and_a_cap_spent_on_reasoning():
    spent = make_client(
        fed_transport(
            [
                b'data: {"choices":[{"delta":{"reasoning_content":"think"}}]}\n\n',
                b'data: {"choices":[{"delta":{},"finish_reason":"length"}]}\n\n',
                b"data: [DONE]\n\n",
            ]
        )
    ).stream("model")
    answered = make_client(
        fed_transport(
            [
                b'data: {"choices":[{"delta":{"reasoning_content":"think"}}]}\n\n',
                b'data: {"choices":[{"delta":{"content":"OK"},"finish_reason":"stop"}]}\n\n',
                b"data: [DONE]\n\n",
            ]
        )
    ).stream("model")

    assert spent["finish_reason"] == "length"
    assert spent["cap_reached_before_answer"] is True
    # Reasoning deltas are streamed output: they count as deltas and as arrival bursts.
    assert spent["delta_count"] == 1
    assert spent["stream_classification"] == "INCONCLUSIVE"
    assert answered["finish_reason"] == "stop"
    assert answered["cap_reached_before_answer"] is False
    assert answered["delta_count"] == 2


class BlockingReadResponse(FakeResponse):
    """read() fills the requested size as http.client does; read1() returns one arrival."""

    def __init__(self, chunks):
        super().__init__(b"".join(chunks), headers={"content-type": "text/event-stream"})
        self.arrivals = list(chunks)

    def read1(self, size=-1):
        return self.arrivals.pop(0) if self.arrivals else b""


def test_stream_counts_arrivals_not_filled_read_buffers():
    transport = FakeTransport()
    transport.replies[OFFICIAL_COMPLETIONS] = [
        BlockingReadResponse(
            [
                b'data: {"choices":[{"delta":{"reasoning_content":"a"}}]}\n\n',
                b'data: {"choices":[{"delta":{"content":"OK"}}]}\n\n',
                b"data: [DONE]\n\n",
            ]
        )
    ]

    result = make_client(transport).stream("model")

    assert result["ok"] is True
    assert result["arrival_bursts"] == 3
    assert result["delta_count"] == 2


def test_stream_over_a_real_connection_sees_each_delayed_chunk_as_its_own_burst():
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    release = threading.Event()
    parts = [
        b'data: {"choices":[{"delta":{"reasoning_content":"a"}}]}\n\n',
        (
            b'data: {"choices":[{"delta":{"content":"OK"},"finish_reason":"stop"}]}\n\n'
            b"data: [DONE]\n\n"
        ),
    ]

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            for index, part in enumerate(parts):
                if index:
                    # The second chunk leaves only after the client has read the first.
                    release.wait(10)
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    ticks = iter(range(1000))

    def clock():
        tick = next(ticks)
        # Ticks 0 and 1 are the send and the headers; the first read is tick 2.
        if tick >= 2:
            release.set()
        return float(tick)

    try:
        client = gateway.GatewayClient(
            "unit-test-key",
            base_url=f"http://127.0.0.1:{server.server_address[1]}/v1",
            allow_custom_base=True,
            timeout=10,
            clock=clock,
        )
        result = client.stream("model")
    finally:
        release.set()
        thread.join(10)
        server.server_close()

    assert result["ok"] is True
    assert result["arrival_bursts"] >= 2
    assert result["distinct_delta_arrivals"] == 2
    assert result["delta_times"][0] < result["delta_times"][-1]
    assert result["finish_reason"] == "stop"


def catalog_entry(model_group, **fields):
    entry = {
        "model_group": model_group,
        "providers": ["must-not-escape"],
        "mode": "chat",
        # The live catalog writes token windows as floats.
        "max_input_tokens": 1000.0,
        "max_output_tokens": 100.0,
        "input_cost_per_token": 1e-07,
        "output_cost_per_token": 2e-07,
        "tpm": 5,
        "rpm": 6,
        "supported_endpoints": ["/must/not/escape"],
        "deployment_pricing": [{"provider": "must-not-escape"}],
    }
    entry.update(fields)
    return entry


def test_models_without_details_makes_one_request_and_prints_ids_only():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))

    result = make_client(transport).list_models()

    assert [call.request.full_url for call in transport.calls] == [OFFICIAL_MODELS]
    assert set(result) == {"ok", "operation", "http_status", "model_ids", "model_count", "call_id"}


def test_models_details_adds_only_the_published_mode_window_and_prices():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a", "model-b", "model-c"))
    transport.add_json(
        OFFICIAL_CATALOG,
        [
            catalog_entry("model-a"),
            catalog_entry(
                "model-b",
                mode=None,
                max_input_tokens=None,
                max_output_tokens=True,
                input_cost_per_token=-1,
                output_cost_per_token="free",
            ),
            catalog_entry("another-key-model"),
            "not-an-entry",
        ],
    )
    output = io.StringIO()

    status = gateway.main(
        ["models", "--details"],
        environ={"KUBETEE_API_KEY": "unit-test-key"},
        transport=transport,
        stdout=output,
    )

    result = json.loads(output.getvalue())
    assert status == 0
    assert result["model_ids"] == ["model-a", "model-b", "model-c"]
    assert result["catalog"] == {"ok": True, "http_status": 200}
    assert result["models"] == [
        {
            "id": "model-a",
            "listed": True,
            "mode": "chat",
            "max_input_tokens": 1000,
            "max_output_tokens": 100,
            "input_cost_per_token": 1e-07,
            "output_cost_per_token": 2e-07,
        },
        {
            "id": "model-b",
            "listed": True,
            "mode": None,
            "max_input_tokens": None,
            "max_output_tokens": None,
            "input_cost_per_token": None,
            "output_cost_per_token": None,
        },
        {
            "id": "model-c",
            "listed": False,
            "mode": None,
            "max_input_tokens": None,
            "max_output_tokens": None,
            "input_cost_per_token": None,
            "output_cost_per_token": None,
        },
    ]
    assert "must-not-escape" not in output.getvalue()
    assert "another-key-model" not in output.getvalue()
    models_call, catalog_call = transport.calls
    assert models_call.request.get_header("Authorization") == "Bearer unit-test-key"
    assert catalog_call.request.full_url == OFFICIAL_CATALOG
    assert catalog_call.request.get_method() == "GET"
    assert catalog_call.request.get_header("Authorization") is None
    assert "unit-test-key" not in str(catalog_call.request.header_items())


@pytest.mark.parametrize(
    "body, status, category",
    [
        (b'{"error":{"message":"down"}}', 503, "server"),
        (b"not json", 200, "response"),
        (b'{"data":[]}', 200, "response"),
    ],
)
def test_models_details_keeps_the_scoped_ids_when_the_catalog_fails(body, status, category):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))
    transport.add(OFFICIAL_CATALOG, body, status=status)

    result = make_client(transport).list_models(details=True)

    assert result["ok"] is True
    assert result["model_ids"] == ["model-a"]
    assert result["catalog"]["ok"] is False
    assert result["catalog"]["error"]["category"] == category
    assert "models" not in result
    assert len(transport.calls) == 2


def test_models_details_does_not_ask_the_catalog_when_discovery_fails():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, {"error": {"message": "no"}}, status=401)

    with pytest.raises(gateway.RequestError):
        make_client(transport).list_models(details=True)
    assert len(transport.calls) == 1


def test_diagnose_never_asks_the_public_catalog():
    transport = FakeTransport()
    transport.add("https://llm.kubetee.ai/health/liveness")
    transport.add("https://llm.kubetee.ai/health/readiness")
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))

    make_client(transport).diagnose()

    assert OFFICIAL_CATALOG not in [call.request.full_url for call in transport.calls]


def test_gateway_documents_describe_the_probe_and_the_status_codes_as_built():
    documents = {
        name: (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        for name in SKILL_NAMES
    }
    cap = str(gateway.DEFAULT_PROBE_MAX_TOKENS)
    for name in ("kubetee-gateway-quickstart", "kubetee-request-troubleshooting"):
        assert "20 tokens" not in documents[name]
        assert f"{cap} tokens" in documents[name]
        assert "--max-tokens" in documents[name]
        assert "cap_reached_before_answer" in documents[name]
    troubleshooting = documents["kubetee-request-troubleshooting"]
    assert "model unavailable to this key" not in troubleshooting
    assert "| 400 or 422 `invalid_request` | A model name the gateway does not know" in (
        troubleshooting
    )
    assert "blocked" in troubleshooting
    discovery = documents["kubetee-model-discovery"]
    assert "selected metadata" not in discovery
    assert "models --details" in discovery
    assert "kubetee_gateway.py catalog" in discovery and "sends no key" in discovery
    for field in ("mode", "max_input_tokens", "input_cost_per_token"):
        assert f"`{field}`" in discovery


@pytest.mark.parametrize(
    "published, printed",
    [
        (1048576.0, 1048576),
        (512.0, 512),
        (512, 512),
        (0.0, 0),
        (None, None),
        (512.5, None),
        (-1.0, None),
        (True, None),
        ("512", None),
    ],
)
def test_catalog_token_windows_accept_whole_floats_only(published, printed):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))
    transport.add_json(
        OFFICIAL_CATALOG,
        [catalog_entry("model-a", max_input_tokens=published, max_output_tokens=published)],
    )

    row = make_client(transport).list_models(details=True)["models"][0]

    assert row["max_input_tokens"] == printed and row["max_output_tokens"] == printed
    assert not isinstance(row["max_input_tokens"], (bool, float))


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "1e999"])
def test_catalog_with_a_non_finite_number_is_a_failed_catalog_not_a_value(literal):
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))
    body = '[{"model_group":"model-a","max_input_tokens":' + literal + "}]"
    transport.add(OFFICIAL_CATALOG, body.encode())

    result = make_client(transport).list_models(details=True)

    assert result["catalog"]["ok"] is False and "models" not in result


def test_published_prices_keep_the_catalog_numbers_including_zero():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_MODELS, model_payload("model-a"))
    transport.add(
        OFFICIAL_CATALOG,
        b'[{"model_group":"model-a","input_cost_per_token":1.2250000000000001e-6,'
        b'"output_cost_per_token":0.0}]',
    )

    row = make_client(transport).list_models(details=True)["models"][0]

    assert row["input_cost_per_token"] == 1.2250000000000001e-6
    assert row["output_cost_per_token"] == 0.0


def test_catalog_command_needs_no_key_and_sends_none():
    transport = FakeTransport()
    transport.add_json(OFFICIAL_CATALOG, [catalog_entry("model-a"), catalog_entry("model-b")])
    output = io.StringIO()

    # A key in the environment is not read for this command.
    for environ in ({}, {"KUBETEE_API_KEY": "unit-test-key"}):
        transport.add_json(OFFICIAL_CATALOG, [catalog_entry("model-a"), catalog_entry("model-b")])
        status = gateway.main(["catalog"], environ=environ, transport=transport, stdout=output)
        assert status == 0
    result = json.loads(output.getvalue().splitlines()[0])

    assert result["key_sent"] is False and result["model_count"] == 2
    assert result["models"][0] == {
        "id": "model-a",
        "listed": True,
        "mode": "chat",
        "max_input_tokens": 1000,
        "max_output_tokens": 100,
        "input_cost_per_token": 1e-07,
        "output_cost_per_token": 2e-07,
    }
    for call in transport.calls:
        assert call.request.full_url == OFFICIAL_CATALOG
        assert call.request.get_header("Authorization") is None
    assert "must-not-escape" not in output.getvalue()


@pytest.mark.parametrize(
    "arguments", [["models"], ["models", "--details"], ["diagnose"], ["complete", "--model", "m"]]
)
def test_every_other_command_still_refuses_to_run_without_a_key(arguments):
    transport = FakeTransport()
    output = io.StringIO()

    status = gateway.main(arguments, environ={}, transport=transport, stdout=output)

    assert status == 2
    assert json.loads(output.getvalue())["error"]["category"] == "configuration"
    assert transport.calls == []


def test_a_keyless_client_cannot_build_an_authenticated_request():
    transport = FakeTransport()
    client = gateway.GatewayClient(None, transport=transport)

    for operation in (client.list_models, lambda: client.complete("m"), lambda: client.stream("m")):
        with pytest.raises(gateway.ConfigError):
            operation()
    assert transport.calls == []


def test_stream_ends_at_the_overall_deadline_without_a_retry():
    chunks = [b'data: {"choices":[{"delta":{"content":"a"}}]}\n\n'] * 5
    transport = fed_transport(chunks)
    ticks = iter([0.0, 1.0, gateway.STREAM_DEADLINE_SECONDS + 1.5, 9999.0, 9999.0])

    with pytest.raises(gateway.RequestError) as caught:
        make_client(transport, clock=lambda: next(ticks)).stream("model")

    assert caught.value.category == "timeout"
    assert "overall deadline" in caught.value.message
    assert len(transport.calls) == 1


def test_stream_prints_a_bounded_number_of_times_and_complete_counts():
    total = gateway.MAX_PRINTED_TIMES + 10
    chunks = [b'data: {"choices":[{"delta":{"content":"a"}}]}\n\n'] * total
    chunks.append(b"data: [DONE]\n\n")
    ticks = iter(float(index) / 100 for index in range(10_000))

    result = make_client(fed_transport(chunks), clock=lambda: next(ticks)).stream("model")

    assert result["ok"] is True
    assert result["delta_count"] == total and result["arrival_bursts"] == total + 1
    for name in ("batch_times", "event_times", "delta_times"):
        assert len(result[name]) == gateway.MAX_PRINTED_TIMES
    assert result["times_truncated"] is True
    assert result["first_delta_time"] < result["last_delta_time"]
    assert result["last_delta_time"] > result["delta_times"][-1]


# --- the delivery verdict rests on arrival times, not on chunk counts --------


def timed_stream(arrivals, *, sent=100.0, headers=0.2):
    """Run the stream probe over deltas that arrive at the given seconds after sending.

    Deltas with the same time arrive in one read, as they do on a real connection.
    """

    groups = {}
    for when in arrivals:
        groups.setdefault(when, []).append(b'data: {"choices":[{"delta":{"content":"1\\n"}}]}\n\n')
    chunks = [b"".join(parts) for parts in groups.values()] + [b"data: [DONE]\n\n"]
    last = max(arrivals) if arrivals else headers
    clock = iter(
        [sent, sent + headers, *(sent + when for when in groups), sent + last, sent + last]
    )
    return make_client(fed_transport(chunks), clock=lambda: next(clock)).stream("model")


# The shape a live probe of a reasoning model showed: many chunks read, yet all seven
# deltas within 0.12 ms of each other. The live report gave the counts and that spread;
# the individual times below are filled in to match them.
RECORDED_ONE_INSTANT = [2.412903, 2.412911, 2.412934, 2.412951, 2.412977, 2.413002, 2.413023]


def test_many_chunks_in_one_instant_are_not_streaming():
    result = timed_stream(RECORDED_ONE_INSTANT)

    assert result["arrival_bursts"] >= 7
    assert result["stream_classification"] == "INCONCLUSIVE"
    assert result["delta_spread_seconds"] == pytest.approx(0.00012)


def test_deltas_spread_over_time_are_streaming():
    arrivals = [0.8 + 0.05 * index for index in range(40)]

    result = timed_stream(arrivals)

    assert result["stream_classification"] == "STREAMING"
    assert result["delta_spread_seconds"] == pytest.approx(1.95)
    assert result["distinct_delta_arrivals"] == 40
    assert result["first_delta_time"] == pytest.approx(0.8)
    assert result["headers_time"] == pytest.approx(0.2)


def test_a_long_answer_that_arrives_at_once_after_a_wait_is_buffered():
    arrivals = [6.5 + 0.0001 * index for index in range(60)]

    result = timed_stream(arrivals, headers=6.4)

    assert result["stream_classification"] == "BUFFERED"
    assert result["delta_spread_seconds"] < gateway.BUFFERED_MAX_SPREAD_SECONDS
    assert result["first_delta_time"] >= gateway.BUFFERED_MIN_WAIT_SECONDS


def test_an_answer_too_short_to_tell_is_inconclusive_even_when_spread():
    result = timed_stream([0.5, 1.0, 1.5])

    assert result["stream_classification"] == "INCONCLUSIVE"


@pytest.mark.parametrize(
    "arrivals, verdict",
    [
        # Enough deltas and spread, but only two arrival times: two large batches.
        ([1.0] * 10 + [2.0] * 10, "INCONCLUSIVE"),
        # At once, but with no wait before it: a fast answer, not shown to be buffered.
        ([0.2 + 0.0001 * index for index in range(20)], "INCONCLUSIVE"),
        # Spread just under the threshold.
        ([1.0 + 0.01 * index for index in range(20)], "INCONCLUSIVE"),
        # Exactly the thresholds.
        ([1.0, 1.1, 1.2, 1.3, 1.3, 1.3, 1.3, 1.3], "STREAMING"),
        ([1.0] * 7 + [1.05], "BUFFERED"),
        ([], "INCONCLUSIVE"),
    ],
)
def test_verdict_boundaries(arrivals, verdict):
    assert gateway.stream_verdict(arrivals) == verdict


def test_the_stream_probe_asks_for_an_answer_long_enough_to_tell_within_the_cap():
    stream = fed_transport([b"data: [DONE]\n\n"])
    make_client(stream).stream("model")
    complete = FakeTransport()
    complete.add_json(OFFICIAL_COMPLETIONS, probe_reply("OK"))
    make_client(complete).complete("model")

    streamed = json.loads(stream.calls[0].request.data)
    assert streamed["messages"] == [{"role": "user", "content": gateway.STREAM_PROMPT}]
    assert "1 to 100" in gateway.STREAM_PROMPT
    assert streamed["max_tokens"] == gateway.DEFAULT_PROBE_MAX_TOKENS
    # The one-word probe is unchanged.
    assert json.loads(complete.calls[0].request.data)["messages"][0]["content"] == (
        gateway.SYNTHETIC_PROMPT
    )


def test_stream_documents_state_the_time_based_rule():
    for name in ("kubetee-gateway-quickstart", "kubetee-request-troubleshooting"):
        document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        for fact in ("`BUFFERED`", "`delta_spread_seconds`", "0.3 seconds", "not on the number"):
            assert fact in document, (name, fact)
        assert "more than one observed arrival burst" not in document
        assert "more than one yields `STREAMING`" not in document

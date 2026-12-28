import base64
import io
import json
import os
import re
import ssl
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "shared"))

import kubetee_generation_client as generation
from skill_tools import package_skills, validate_repository

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE = "https://llm.kubetee.ai/v1"
PRICING = "https://llm.kubetee.ai/gamma/pricing.json"
VIDEOS = f"{BASE}/videos"
SKILLS = ("kubetee-video-generation", "kubetee-image-generation", "kubetee-decisions")
GENERATION_VERSIONS = {
    "kubetee-video-generation": "0.1.3",
    "kubetee-image-generation": "0.1.4",
    "kubetee-decisions": "0.1.4",
}
# Made-up model IDs: the client carries none, it reads them from the price list.
VIDEO_ID = "acme/video-one"
IMAGE_ID = "acme/image-one"
DECISION_ID = "acme/decide-one"
MODES = {VIDEO_ID: "video_generation", IMAGE_ID: "image_generation", DECISION_ID: "decisions"}
KEY = "unit-test-key"
# The shape of a gateway model ID, and the product and vendor names of the models
# that were public when this test was written. None may appear in a package.
MODEL_ID_SHAPE = re.compile(r"[a-z0-9-]+/[A-Za-z0-9.-]+-tee")
# The one exception: the gateway's own auto-routing name, in the document that
# tells a client how to choose a model and in the guide to the whole platform. It
# names no model, vendor or product, and the models behind it are not listed there.
AUTO_ROUTING_ID = "kubetee/auto-tee"
AUTO_ROUTING_DOCUMENT = Path("skills/kubetee-model-discovery/SKILL.md")
PLATFORM_GUIDE = Path("skills/kubetee-platform-guide/SKILL.md")
PRODUCT_NAMES = re.compile(
    "|".join(
        "".join(parts)
        for parts in (
            ("mini", "max"),
            ("re", "ax"),
            ("decision", "models"),
            ("hai", "luo"),
            ("ki", "mi"),
            ("moon", "shot"),
            ("deep", "seek"),
            ("glm-",),
            ("z-", "ai"),
            ("mini", "lm"),
            ("sentence-", "transformers"),
            ("qw", "en"),
            ("gem", "ma"),
        )
    ),
    re.IGNORECASE,
)
PNG = b"\x89PNG\r\n\x1a\n" + b"synthetic-png"
JPEG = b"\xff\xd8\xff" + b"synthetic-jpeg"
WEBP = b"RIFF\x10\x00\x00\x00WEBP" + b"synthetic-webp"
BY_EXTENSION = {".png": PNG, ".jpg": JPEG, ".jpeg": JPEG, ".webp": WEBP}
# Synthetic prices only: none of these is a real KubeTEE price.
SYNTHETIC_PRICES = {
    VIDEO_ID: {"output_cost_per_second": 0.25},
    IMAGE_ID: {"output_cost_per_image": 0.5},
    DECISION_ID: {"input_cost_per_token": 0.001, "output_cost_per_token": 0},
}


def price_document(prices=None, modes=None):
    listed = SYNTHETIC_PRICES if prices is None else prices
    kinds = MODES if modes is None else modes
    models = [
        {"model": model, "mode": kinds.get(model), "usd_per_token": [price]}
        for model, price in listed.items()
    ]
    return {"version": 1, "currency": "USD", "models": models}


class FakeResponse(io.BytesIO):
    def __init__(self, body, status=200, headers=None):
        super().__init__(body)
        self.status = status
        self.headers = headers or {}


class FakeTransport:
    def __init__(self):
        self.replies = {}
        self.calls = []
        # Price-list reads that the test did not script: answered with the synthetic
        # list and kept apart, so `calls` stays the requests the test is about.
        self.catalog_reads = []

    def add(self, method, url, body=b"{}", *, status=200, headers=None, exception=None):
        reply = exception or FakeResponse(body, status, headers)
        self.replies.setdefault((method, url), []).append(reply)

    def add_json(self, method, url, payload, **kwargs):
        self.add(method, url, json.dumps(payload).encode(), **kwargs)

    def add_prices(self, prices=None):
        self.add_json("GET", PRICING, price_document(prices))

    def __call__(self, request, timeout, context):
        key = (request.get_method(), request.full_url)
        if key == ("GET", PRICING) and key not in self.replies:
            self.catalog_reads.append((request, timeout, context))
            return FakeResponse(json.dumps(price_document()).encode())
        self.calls.append((request, timeout, context))
        assert self.replies.get(key), f"unexpected request: {key}"
        reply = self.replies[key].pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def methods(self):
        return [(request.get_method(), request.full_url) for request, _, _ in self.calls]


class ShownModelClient(generation.GenerationClient):
    """The client after the price step: the user was shown the synthetic model IDs."""

    def video_create(self, *args, **kwargs):
        if "model" not in kwargs:
            kwargs.setdefault("approved_model", VIDEO_ID)
        return super().video_create(*args, **kwargs)

    def image_generate(self, *args, **kwargs):
        if "model" not in kwargs:
            kwargs.setdefault("approved_model", IMAGE_ID)
        return super().image_generate(*args, **kwargs)

    def image_edit(self, *args, **kwargs):
        if "model" not in kwargs:
            kwargs.setdefault("approved_model", IMAGE_ID)
        return super().image_edit(*args, **kwargs)

    def decide(self, *args, **kwargs):
        if "model" not in kwargs:
            kwargs.setdefault("approved_model", DECISION_ID)
        return super().decide(*args, **kwargs)


def make_client(transport, key=KEY, **kwargs):
    return ShownModelClient(key, transport=transport, **kwargs)


def strict_client(transport, key=KEY, **kwargs):
    return generation.GenerationClient(key, transport=transport, **kwargs)


def video_object(status="queued", **overrides):
    payload = {
        "id": "video_synthetic-1",
        "object": "video",
        "status": status,
        "created_at": 1700000000,
        "completed_at": None,
        "expires_at": None,
        "error": None,
        "progress": 0,
        "remixed_from_video_id": None,
        "seconds": "6",
        "size": None,
        "model": VIDEO_ID,
        "usage": {"duration_seconds": 6.0},
    }
    payload.update(overrides)
    return payload


def multipart_parts(request):
    boundary = request.get_header("Content-type").split("boundary=", 1)[1].encode()
    parts = []
    for raw in request.data.split(b"--" + boundary)[1:-1]:
        head, _, content = raw.strip(b"\r\n").partition(b"\r\n\r\n")
        name = re.search(rb'name="([^"]+)"', head).group(1).decode()
        filename = re.search(rb'filename="([^"]+)"', head)
        parts.append((name, filename.group(1).decode() if filename else None, content))
    return parts


def write_image(tmp_path, name, content=None):
    path = tmp_path / name
    path.write_bytes(BY_EXTENSION.get(path.suffix, PNG) if content is None else content)
    return str(path)


def error_of(callable_, *args, **kwargs):
    with pytest.raises(generation.ClientError) as caught:
        callable_(*args, **kwargs)
    return caught.value


# --- prices ---------------------------------------------------------------


def test_price_is_read_without_a_credential_over_tls13_from_the_public_list():
    transport = FakeTransport()
    transport.add_prices()

    result = make_client(transport).price("video")

    request, _, context = transport.calls[0]
    assert transport.methods() == [("GET", PRICING)]
    assert request.get_header("Authorization") is None
    assert context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert result["listed"] is True
    assert result["usd_per_second"] == 0.25
    assert result["prices"] == [{"output_cost_per_second": 0.25}]


def test_price_needs_no_key_and_reports_an_unlisted_model_without_guessing():
    transport = FakeTransport()
    transport.add_prices({})

    result = make_client(transport, key=None).video_quote(6, model="acme/unlisted")

    assert result["model"] == "acme/unlisted" and result["model_source"] == "argument"
    assert result["listed"] is False
    assert result["prices"] == []
    assert result["estimated_cost_usd"] is None
    assert result["submitted"] is False


@pytest.mark.parametrize(
    "prices",
    [
        [{"output_cost_per_second": 0.25}, {"output_cost_per_second": 0.5}],
        [{"output_cost_per_second": 0.25, "output_cost_per_second_2k": 0.5}],
        [{"output_cost_per_second": 0.25, "output_cost_per_video_per_second": 0.25}],
        [{"input_cost_per_token": 0.001}],
    ],
)
def test_ambiguous_or_missing_per_second_prices_never_become_an_estimate(prices):
    transport = FakeTransport()
    models = [{"model": VIDEO_ID, "mode": "video_generation", "usd_per_token": prices}]
    transport.add_json("GET", PRICING, {"currency": "USD", "models": models})

    result = make_client(transport).video_quote(6)

    assert result["listed"] is True
    assert result["estimated_cost_usd"] is None


@pytest.mark.parametrize(
    "document",
    [
        [],
        {"models": {}},
        {"models": [{"model": VIDEO_ID, "mode": "video_generation"}]},
        {
            "models": [
                {"model": VIDEO_ID, "mode": "video_generation", "usd_per_token": [{"tiered": {}}]}
            ]
        },
        {"models": [{"model": VIDEO_ID, "mode": "video_generation", "usd_per_token": [{"x": -1}]}]},
    ],
)
def test_unreadable_price_lists_fail_closed(document):
    transport = FakeTransport()
    transport.add_json("GET", PRICING, document)

    assert error_of(make_client(transport).price, "video").category == "response"


@pytest.mark.parametrize("field", ["output_cost_per_video_per_second", "output_cost_per_second"])
def test_video_quote_multiplies_requested_seconds_by_the_current_price(field):
    transport = FakeTransport()
    transport.add_prices({VIDEO_ID: {field: 0.25, "input_cost_per_token": 0}})

    assert make_client(transport).video_quote(6.5)["estimated_cost_usd"] == 1.625


# --- video ----------------------------------------------------------------


@pytest.mark.parametrize("seconds", [0, 1, 3.99, -4, float("nan"), float("inf"), True])
def test_durations_under_four_seconds_are_refused_before_any_request(seconds):
    transport = FakeTransport()
    client = make_client(transport)

    assert error_of(client.video_quote, seconds).category == "usage"
    assert (
        error_of(
            client.video_create, "p", seconds, aspect_ratio="1:1", approved_cost_usd=1
        ).category
        == "usage"
    )
    assert transport.calls == []


@pytest.mark.parametrize("approved", [None, 1.49, 1.51, 0.0])
def test_video_create_submits_nothing_without_approval_of_the_current_estimate(approved):
    transport = FakeTransport()
    transport.add_prices()

    error = error_of(
        make_client(transport).video_create, "p", 6, aspect_ratio="1:1", approved_cost_usd=approved
    )

    assert error.category == "approval_required"
    assert "1.500000 USD" in error.message
    assert transport.methods() == [("GET", PRICING)]


def test_video_create_with_no_published_price_needs_the_explicit_unknown_cost_flag():
    transport = FakeTransport()
    # Listed, but with two per-second prices: no single price can be estimated.
    for _ in range(2):
        transport.add_prices(
            {VIDEO_ID: {"output_cost_per_second": 1, "output_cost_per_second_2k": 2}}
        )
    transport.add_json("POST", VIDEOS, video_object())
    client = make_client(transport)

    unlisted = {"aspect_ratio": "1:1", "model": VIDEO_ID}
    error = error_of(client.video_create, "p", 6, approved_cost_usd=1.5, **unlisted)
    assert error.category == "approval_required"
    assert transport.methods() == [("GET", PRICING)]

    result = client.video_create("p", 6, approve_unpublished_price=True, **unlisted)
    assert result["submitted"] is True
    assert result["estimated_cost_usd"] is None


def test_text_to_video_is_one_multipart_create_with_exact_fields():
    transport = FakeTransport()
    transport.add_prices()
    transport.add_json("POST", VIDEOS, video_object(), headers={"x-litellm-call-id": "call-1"})

    result = make_client(transport).video_create(
        "a synthetic prompt", 6, approved_cost_usd=1.5, size="1344x768", aspect_ratio="16:9"
    )

    assert transport.methods() == [("GET", PRICING), ("POST", VIDEOS)]
    request = transport.calls[1][0]
    assert request.get_header("Authorization") == f"Bearer {KEY}"
    assert multipart_parts(request) == [
        ("model", None, VIDEO_ID.encode()),
        ("prompt", None, b"a synthetic prompt"),
        ("seconds", None, b"6"),
        ("size", None, b"1344x768"),
        ("aspect_ratio", None, b"16:9"),
    ]
    assert result["video_id"] == "video_synthetic-1"
    assert result["status"] == "queued"
    assert (result["seconds"], result["size"], result["duration_seconds"]) == ("6", None, 6.0)
    assert (result["progress"], result["created_at"], result["error"]) == (0, 1700000000, None)
    assert result["call_id"] == "call-1"
    assert result["estimated_cost_usd"] == 1.5
    assert result["submitted"] is True


def test_text_to_video_without_an_aspect_ratio_is_refused_before_any_request():
    transport = FakeTransport()

    error = error_of(make_client(transport).video_create, "p", 6, approved_cost_usd=1.5)

    assert error.category == "usage" and "--aspect-ratio" in error.message
    assert transport.calls == []


@pytest.mark.parametrize(
    "body",
    [
        {"error": {"message": f"synthetic rejection {KEY}", "type": "invalid_request_error"}},
        {"error": "synthetic rejection [REDACTED]"},
    ],
)
def test_a_successful_reply_with_the_jobs_own_error_is_a_failed_job_with_its_message(body):
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-1"
    transport.add_json("GET", url, body)
    transport.add_json("GET", url, body)
    client = make_client(transport, sleep=lambda _: None, clock=lambda: 0.0)

    result = client.video_status("video_synthetic-1")
    waited = client.video_wait("video_synthetic-1", interval=15, max_wait=600)

    assert result["status"] == "failed" and result["ok"] is False
    assert result["rejected_after_acceptance"] is True
    assert result["error"] == {"message": "synthetic rejection [REDACTED]"}
    assert (waited["status"], waited["ok"], waited["timed_out"]) == ("failed", False, False)
    assert waited["polls"] == 1 and transport.methods() == [("GET", url)] * 2


@pytest.mark.parametrize("status", [400, 413, 422])
def test_a_rejected_status_request_for_an_outside_id_is_not_called_a_charged_failure(status):
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-typo"
    for _ in range(2):
        transport.add_json("GET", url, {"error": {"message": "synthetic bad id"}}, status=status)
    client = make_client(transport, sleep=lambda _: None, clock=lambda: 0.0)

    error = error_of(client.video_status, "video_synthetic-typo")
    waited = error_of(client.video_wait, "video_synthetic-typo", interval=15, max_wait=600)

    for caught in (error, waited):
        assert (caught.category, caught.http_status) == ("invalid_request", status)
        assert "synthetic bad id" in caught.message
        assert "check that the video ID is exact and complete" in caught.message
        assert "charged nothing" in caught.message
        assert "rejected_after_acceptance" not in json.dumps(caught.as_dict())


def test_cli_status_for_a_mistyped_id_exits_1_with_a_plain_request_error():
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-typo"
    transport.add_json("GET", url, {"error": {"message": "synthetic bad id"}}, status=400)

    code, result = run_cli(["video-status", "--id", "video_synthetic-typo"], transport)

    assert code == 1 and result["ok"] is False and "status" not in result
    assert result["error"]["category"] == "invalid_request"
    assert "charged nothing" in result["error"]["message"]


def test_a_rejected_status_request_for_a_job_this_client_created_is_the_jobs_rejection():
    transport = FakeTransport()
    transport.add_prices()
    transport.add_json("POST", VIDEOS, video_object())
    url = f"{VIDEOS}/video_synthetic-1"
    transport.add_json("GET", url, {"error": {"message": "synthetic rejection"}}, status=422)
    client = make_client(transport)
    client.video_create("p", 6, aspect_ratio="1:1", approved_cost_usd=1.5)

    result = client.video_status("video_synthetic-1")

    assert (result["status"], result["http_status"]) == ("failed", 422)
    assert result["rejected_after_acceptance"] is True
    assert result["error"] == {"message": "synthetic rejection"}


@pytest.mark.parametrize(
    "status, category", [(404, "not_found"), (401, "authentication"), (500, "server")]
)
def test_other_status_failures_stay_errors_and_are_not_called_a_failed_job(status, category):
    transport = FakeTransport()
    transport.add_json(
        "GET", f"{VIDEOS}/video_synthetic-1", {"error": {"message": "x"}}, status=status
    )

    assert error_of(make_client(transport).video_status, "video_synthetic-1").category == category


@pytest.mark.parametrize("names", [["a.png"], ["a.png", "b.jpg", "c.webp"]])
def test_reference_images_are_sent_as_ordered_file_parts_and_nothing_else(tmp_path, names):
    contents = [
        BY_EXTENSION[Path(name).suffix] + str(index).encode() for index, name in enumerate(names)
    ]
    paths = [write_image(tmp_path, name, content) for name, content in zip(names, contents)]
    transport = FakeTransport()
    transport.add_prices()
    transport.add_json("POST", VIDEOS, video_object(size="768x768"))

    result = make_client(transport).video_create(
        "p", 4, approved_cost_usd=1.0, references=generation.load_uploads(paths)
    )

    parts = multipart_parts(transport.calls[1][0])
    assert [name for name, _, _ in parts] == [
        "model",
        "prompt",
        "seconds",
        *["input_references"] * len(names),
    ]
    assert [content for _, filename, content in parts if filename] == contents
    assert str(tmp_path).encode() not in transport.calls[1][0].data
    assert result["reference_count"] == len(names)
    assert result["size"] == "768x768"


def test_a_rejected_reference_upload_names_the_file_part_and_is_not_retried(tmp_path):
    transport = FakeTransport()
    transport.add_prices()
    error = {
        "message": "synthetic rejection",
        "type": "invalid_request_error",
        "param": "body.input_references.0",
        "code": "400",
    }
    transport.add_json("POST", VIDEOS, {"error": error}, status=400)
    uploads = generation.load_uploads([write_image(tmp_path, "a.png")])

    caught = error_of(
        make_client(transport).video_create, "p", 4, approved_cost_usd=1.0, references=uploads
    )

    assert (caught.category, caught.http_status) == ("invalid_request", 400)
    assert caught.message == "synthetic rejection (param: body.input_references.0)"
    assert transport.methods().count(("POST", VIDEOS)) == 1


def test_upload_loader_accepts_only_bounded_nonempty_local_images(tmp_path, monkeypatch):
    assert error_of(generation.load_uploads, [write_image(tmp_path, "a.txt")]).category == "usage"
    assert error_of(generation.load_uploads, [str(tmp_path / "missing.png")]).category == "usage"
    assert error_of(generation.load_uploads, [write_image(tmp_path, "e.png", b"")]).category == (
        "usage"
    )
    monkeypatch.setattr(generation, "MAX_UPLOAD_BYTES", 8)
    assert error_of(generation.load_uploads, [write_image(tmp_path, "big.png")]).category == "usage"
    monkeypatch.setattr(generation, "MAX_UPLOAD_FILES", 1)
    two = [write_image(tmp_path, "1.png", b"x"), write_image(tmp_path, "2.png", b"y")]
    assert error_of(generation.load_uploads, two).category == "usage"


def test_create_timeout_reports_a_possibly_billed_job_and_is_never_retried():
    transport = FakeTransport()
    transport.add_prices()
    transport.add("POST", VIDEOS, exception=TimeoutError("synthetic"))

    error = error_of(
        make_client(transport).video_create, "p", 6, aspect_ratio="1:1", approved_cost_usd=1.5
    )

    assert error.category == "timeout"
    assert "may have been accepted and billed" in error.message
    assert error.as_dict()["retry_attempted"] is False
    assert transport.methods().count(("POST", VIDEOS)) == 1


@pytest.mark.parametrize(
    "status, category",
    [(400, "invalid_request"), (401, "authentication"), (403, "permission"), (500, "server")],
)
def test_create_failures_are_classified_redacted_and_not_retried(status, category):
    transport = FakeTransport()
    transport.add_prices()
    body = {"error": {"message": f"rejected Bearer {KEY} api_key=another-secret"}}
    transport.add_json("POST", VIDEOS, body, status=status)

    error = error_of(
        make_client(transport).video_create, "p", 6, aspect_ratio="1:1", approved_cost_usd=1.5
    )

    assert (error.category, error.http_status) == (category, status)
    assert KEY not in error.message and "another-secret" not in error.message
    assert len(transport.calls) == 2


@pytest.mark.parametrize(
    "payload",
    [[], {"object": "list"}, {"object": "video", "id": "ok"}, video_object(id="bad/../id")],
)
def test_malformed_video_objects_are_rejected(payload):
    transport = FakeTransport()
    transport.add_json("GET", f"{VIDEOS}/video_synthetic-1", payload)

    assert error_of(make_client(transport).video_status, "video_synthetic-1").category == "response"


@pytest.mark.parametrize("video_id", ["", "a/b", "a?b", "a b", "../x", "a#b", None])
def test_unsafe_video_ids_never_reach_the_network(video_id):
    transport = FakeTransport()
    client = make_client(transport)

    assert error_of(client.video_status, video_id).category == "usage"
    assert error_of(client.video_download, video_id, "unused.mp4", max_bytes=10).category == "usage"
    assert transport.calls == []


def test_wait_polls_status_until_completed_without_creating_anything():
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-1"
    transport.add_json("GET", url, video_object("queued"))
    transport.add_json("GET", url, video_object("in_progress", progress=40))
    transport.add_json("GET", url, video_object("completed", expires_at=1700003600))
    sleeps = []

    result = make_client(transport, sleep=sleeps.append, clock=lambda: 0.0).video_wait(
        "video_synthetic-1", interval=15, max_wait=600
    )

    assert transport.methods() == [("GET", url)] * 3
    assert sleeps == [15, 15]
    assert result["status"] == "completed" and result["ok"] is True
    assert result["timed_out"] is False and result["polls"] == 3
    assert result["expires_at"] == 1700003600


def test_wait_stops_at_the_time_bound_and_reports_a_failed_job_as_not_ok():
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-1"
    transport.add_json("GET", url, video_object("in_progress"))
    transport.add_json("GET", url, video_object("failed", error={"message": f"bad {KEY}"}))
    ticks = iter([0.0, 100.0, 0.0, 0.0])
    client = make_client(transport, sleep=lambda _: None, clock=lambda: next(ticks))

    timed_out = client.video_wait("video_synthetic-1", interval=15, max_wait=60)
    failed = client.video_wait("video_synthetic-1", interval=15, max_wait=60)

    assert timed_out["timed_out"] is True and timed_out["ok"] is False
    assert failed["status"] == "failed" and failed["ok"] is False
    assert failed["error"] == {"message": "bad [REDACTED]"}
    assert error_of(client.video_wait, "video_synthetic-1", interval=1, max_wait=60)


def test_download_writes_a_new_file_and_reports_its_hash(tmp_path):
    import hashlib

    content = b"\x00\x00\x00\x18ftypmp42" + b"synthetic-video" * 9000
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-1/content"
    transport.add("GET", url, content, headers={"Content-Type": "video/mp4"})
    output = tmp_path / "clip.mp4"

    result = make_client(transport).video_download(
        "video_synthetic-1", str(output), max_bytes=10**6
    )

    assert output.read_bytes() == content
    assert result["bytes"] == len(content)
    assert result["sha256"] == hashlib.sha256(content).hexdigest()
    assert result["looks_like_mp4"] is True and result["content_type"] == "video/mp4"


def test_download_never_overwrites_and_leaves_no_partial_file(tmp_path):
    transport = FakeTransport()
    url = f"{VIDEOS}/video_synthetic-1/content"
    existing = tmp_path / "existing.mp4"
    existing.write_bytes(b"keep")
    client = make_client(transport)

    transport.add("GET", url, b"new")
    refused = error_of(client.video_download, "video_synthetic-1", str(existing), max_bytes=10)
    assert refused.category == "usage"
    assert existing.read_bytes() == b"keep"

    transport.add("GET", url, b"x" * 100)
    too_large = tmp_path / "large.mp4"
    error = error_of(client.video_download, "video_synthetic-1", str(too_large), max_bytes=10)
    assert error.category == "response"
    assert not too_large.exists()

    transport.add_json("GET", url, {"error": {"message": "expired"}}, status=404)
    missing = tmp_path / "missing.mp4"
    error = error_of(client.video_download, "video_synthetic-1", str(missing), max_bytes=10)
    assert (error.category, error.http_status) == ("not_found", 404)
    assert not missing.exists()


# --- images ---------------------------------------------------------------


def image_payload(*contents):
    data = [{"b64_json": base64.b64encode(content).decode()} for content in contents]
    return {"created": 1, "data": data, "usage": {"input_tokens": 3, "output_tokens": 5}}


def test_image_generation_needs_approval_before_any_request(tmp_path):
    transport = FakeTransport()

    error = error_of(make_client(transport).image_generate, "p", str(tmp_path))

    assert error.category == "approval_required"
    assert transport.calls == []


def test_image_generation_posts_json_and_writes_decoded_files_without_echoing_them(tmp_path):
    import hashlib

    url = f"{BASE}/images/generations"
    transport = FakeTransport()
    transport.add_json("POST", url, image_payload(PNG, JPEG))

    result = make_client(transport).image_generate(
        "a synthetic prompt", str(tmp_path), approve_billable=True, count=2, size="1024x1024"
    )

    request = transport.calls[0][0]
    assert request.get_header("Content-type") == "application/json"
    assert json.loads(request.data) == {
        "model": IMAGE_ID,
        "prompt": "a synthetic prompt",
        "n": 2,
        "size": "1024x1024",
    }
    assert (tmp_path / "image-0.png").read_bytes() == PNG
    assert (tmp_path / "image-1.jpg").read_bytes() == JPEG
    assert [image["format"] for image in result["images"]] == ["png", "jpg"]
    assert result["images"][0]["sha256"] == hashlib.sha256(PNG).hexdigest()
    assert result["usage"] == {"input_tokens": 3, "output_tokens": 5}
    assert "b64_json" not in json.dumps(result)
    assert len(transport.calls) == 1


def test_image_edit_sends_one_image_file_part_per_input(tmp_path):
    url = f"{BASE}/images/edits"
    transport = FakeTransport()
    transport.add_json("POST", url, image_payload(PNG))
    paths = [write_image(tmp_path, "in-a.png"), write_image(tmp_path, "in-b.jpg", JPEG)]
    out = tmp_path / "out"
    out.mkdir()

    result = make_client(transport).image_edit(
        "make it synthetic", generation.load_uploads(paths), str(out), approve_billable=True
    )

    parts = multipart_parts(transport.calls[0][0])
    assert parts[:3] == [
        ("model", None, IMAGE_ID.encode()),
        ("prompt", None, b"make it synthetic"),
        ("n", None, b"1"),
    ]
    assert [(name, content) for name, filename, content in parts if filename] == [
        ("image", PNG),
        ("image", JPEG),
    ]
    assert (out / "edit-0.png").read_bytes() == PNG
    assert result["image_count"] == 1
    assert error_of(
        make_client(transport).image_edit, "p", [], str(out), approve_billable=True
    ).category == ("usage")


@pytest.mark.parametrize(
    "payload",
    [
        {"data": []},
        {"data": [{"url": "https://example.invalid/image.png"}]},
        {"data": [{"b64_json": "not base64!"}]},
        {"data": [{"b64_json": base64.b64encode(b"GIF89a-synthetic").decode()}]},
    ],
)
def test_unusable_image_responses_are_rejected_and_write_nothing(tmp_path, payload):
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/images/generations", payload)

    error = error_of(
        make_client(transport).image_generate, "p", str(tmp_path), approve_billable=True
    )

    assert error.category == "response"
    assert list(tmp_path.iterdir()) == []


def test_image_response_is_bounded_and_existing_files_are_never_overwritten(tmp_path):
    url = f"{BASE}/images/generations"
    transport = FakeTransport()
    transport.add_json("POST", url, image_payload(PNG))
    client = make_client(transport)

    error = error_of(
        client.image_generate, "p", str(tmp_path), approve_billable=True, max_response_bytes=16
    )
    assert error.category == "response" and "size bound" in error.message

    (tmp_path / "image-0.png").write_bytes(b"keep")
    transport.add_json("POST", url, image_payload(PNG))
    error = error_of(client.image_generate, "p", str(tmp_path), approve_billable=True)
    assert error.category == "usage"
    assert (tmp_path / "image-0.png").read_bytes() == b"keep"


@pytest.mark.parametrize(
    "options", [{"count": 0}, {"count": 9}, {"count": True}, {"size": "big"}, {"size": "0x10"}]
)
def test_image_arguments_are_validated_before_any_request(tmp_path, options):
    transport = FakeTransport()
    client = make_client(transport)

    error = error_of(client.image_generate, "p", str(tmp_path), approve_billable=True, **options)
    assert error.category == "usage"
    missing = error_of(client.image_generate, "p", str(tmp_path / "no"), approve_billable=True)
    assert missing.category == "usage"
    assert error_of(client.image_generate, " ", str(tmp_path), approve_billable=True)
    assert transport.calls == []


# --- decisions --------------------------------------------------------------

SYSTEMONE_BODY = {
    "state": "A synthetic customer message.",
    "questions": {
        "refund": {"type": "noul", "instructions": "Is this a refund request?"},
        "urgency": {"type": "choice", "criteria": {"low": None, "high": None}},
        "mood": {"type": "score", "criteria": ["calm", "angry"]},
    },
}
DECISIONS_BODY = {
    "input": "A synthetic customer message.",
    "questions": [
        {"type": "predicate", "name": "refund", "instructions": "Is this a refund request?"},
        {
            "type": "choice",
            "name": "urgency",
            "instructions": "How urgent?",
            "choices": [{"value": "low"}, {"value": "high"}],
        },
        {
            "type": "score",
            "name": "mood",
            "instructions": "How angry?",
            "levels": [{"label": "calm"}, {"label": "angry"}],
        },
    ],
}
SYSTEMONE_ANSWERS = {
    "refund": {"type": "noul", "noul": 0.91, "probabilities": {"false": 0.09, "true": 0.91}},
    "urgency": {"type": "choice", "choice": "high", "probabilities": {"low": 0.1, "high": 0.9}},
    "mood": {"type": "score", "score": 0.7, "probabilities": {"0": 0.3, "1": 0.7}},
}


@pytest.mark.parametrize("coverage, partial", [("all", False), ("partial", True)])
def test_systemone_pins_the_model_and_reads_only_coverage_from_provenance(coverage, partial):
    url = f"{BASE}/systemone"
    transport = FakeTransport()
    reply = {
        "model": "synthetic-served-name",
        "answers": SYSTEMONE_ANSWERS,
        "usage": {"input_tokens": 153, "output_tokens": 0},
        "provenance": {"coverage": coverage, "synthetic_internal_key": "must-not-escape"},
    }
    transport.add_json("POST", url, reply, headers={"x-litellm-call-id": "call-9"})

    result = make_client(transport).decide("systemone", SYSTEMONE_BODY, approve_billable=True)

    request = transport.calls[0][0]
    assert request.get_header("Authorization") == f"Bearer {KEY}"
    assert json.loads(request.data) == {**SYSTEMONE_BODY, "model": DECISION_ID}
    assert result["answers"] == SYSTEMONE_ANSWERS
    assert result["usage"] == {"input_tokens": 153, "output_tokens": 0}
    assert (result["coverage"], result["partial_coverage"]) == (coverage, partial)
    assert result["response_model"] == "synthetic-served-name"
    assert "provenance" not in result and "must-not-escape" not in json.dumps(result)
    assert (result["question_count"], result["answer_count"]) == (3, 3)
    assert len(transport.calls) == 1


@pytest.mark.parametrize("extra", [{}, {"coverage": "partial"}, {"provenance": "partial"}])
def test_coverage_is_unknown_unless_provenance_reports_it(extra):
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/systemone", {"answers": SYSTEMONE_ANSWERS, **extra})

    result = make_client(transport).decide("systemone", SYSTEMONE_BODY, approve_billable=True)

    assert result["coverage"] is None and result["partial_coverage"] is False
    assert result["response_model"] is None


def test_decisions_route_returns_ordered_answers_usage_and_no_coverage():
    url = f"{BASE}/decisions"
    answers = [
        {"type": "predicate", "name": "refund", "probability": 0.91},
        {"type": "choice", "name": "urgency", "choice": "high", "probabilities": []},
        {"type": "score", "name": "mood", "score": 0.7, "probabilities": []},
    ]
    usage = {
        "input_tokens": 153,
        "input_tokens_details": {},
        "output_tokens": 0,
        "output_tokens_details": {},
        "total_tokens": 153,
    }
    transport = FakeTransport()
    transport.add_json(
        "POST", url, {"model": "synthetic-served-name", "answers": answers, "usage": usage}
    )

    result = make_client(transport).decide("decisions", DECISIONS_BODY, approve_billable=True)

    assert json.loads(transport.calls[0][0].data)["model"] == DECISION_ID
    assert result["answers"] == answers
    assert result["coverage"] is None and result["partial_coverage"] is False
    assert result["usage"] == {"input_tokens": 153, "output_tokens": 0}


def test_decision_requests_need_approval_before_any_request():
    transport = FakeTransport()

    error = error_of(make_client(transport).decide, "systemone", SYSTEMONE_BODY)

    assert error.category == "approval_required"
    assert transport.calls == []


@pytest.mark.parametrize(
    "route, body",
    [
        ("systemone", {**SYSTEMONE_BODY, "images": ["data:image/png;base64,AAAA"]}),
        ("systemone", {**SYSTEMONE_BODY, "assets": {"a": {"format": "png", "data_base64": "AA"}}}),
        ("decisions", {**DECISIONS_BODY, "audio": ["data:audio/wav;base64,AAAA"]}),
        ("decisions", {**DECISIONS_BODY, "videos": ["data:video/mp4;base64,AAAA"]}),
        ("systemone", {**SYSTEMONE_BODY, "questions": {"b": {"type": "box", "instructions": "x"}}}),
        ("decisions", {**DECISIONS_BODY, "questions": [{"type": "box", "instructions": "x"}]}),
        ("decisions", {**DECISIONS_BODY, "questions": [{"type": "noul", "instructions": "x"}]}),
        ("systemone", {**SYSTEMONE_BODY, "questions": DECISIONS_BODY["questions"]}),
        ("decisions", {**DECISIONS_BODY, "questions": SYSTEMONE_BODY["questions"]}),
        (
            "decisions",
            {
                **DECISIONS_BODY,
                "input": [
                    {
                        "role": "user",
                        "content": [
                            {"type": "input_image", "image_url": "https://x.invalid/a.png"}
                        ],
                    }
                ],
            },
        ),
        ("systemone", {**SYSTEMONE_BODY, "state": ""}),
        ("systemone", {"questions": SYSTEMONE_BODY["questions"]}),
        ("systemone", {**SYSTEMONE_BODY, "questions": {}}),
        ("systemone", {**SYSTEMONE_BODY, "model": "another/model"}),
        ("systemone", []),
        ("extraction", SYSTEMONE_BODY),
    ],
)
def test_non_text_or_malformed_decision_requests_are_refused_before_any_request(route, body):
    transport = FakeTransport()

    error = error_of(make_client(transport).decide, route, body, approve_billable=True)

    assert error.category == "usage"
    assert transport.calls == []


@pytest.mark.parametrize(
    "route, payload",
    [
        ("systemone", {"answers": {}}),
        ("systemone", {"answers": []}),
        ("decisions", {"answers": {"a": {}}}),
        ("decisions", {}),
    ],
)
def test_decision_responses_without_answers_in_the_route_shape_are_rejected(route, payload):
    body = SYSTEMONE_BODY if route == "systemone" else DECISIONS_BODY
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/{route}", payload)

    error = error_of(make_client(transport).decide, route, body, approve_billable=True)

    assert error.category == "response"


# --- configuration and CLI --------------------------------------------------


@pytest.mark.parametrize(
    "base_url",
    [
        "https://example.invalid/v1",
        "http://llm.kubetee.ai/v1",
        "https://llm.kubetee.ai/v1/v1",
        "https://user:pass@llm.kubetee.ai/v1",
        "https://llm.kubetee.ai/v1?x=1",
        "https://llm.kubetee.ai",
    ],
)
def test_nonofficial_bases_fail_closed_and_custom_bases_must_be_loopback(base_url):
    assert error_of(make_client, FakeTransport(), base_url=base_url).category == "configuration"
    if "example.invalid" in base_url:
        error = error_of(make_client, FakeTransport(), base_url=base_url, allow_custom_base=True)
        assert "loopback" in error.message
    client = make_client(
        FakeTransport(), base_url="http://127.0.0.1:4000/v1", allow_custom_base=True
    )
    assert client.base_url == "http://127.0.0.1:4000/v1"


@pytest.mark.parametrize("key", ["", " padded ", "sk-1234", "<your key>", "bad\nkey"])
def test_placeholder_or_malformed_keys_are_rejected(key):
    assert error_of(make_client, FakeTransport(), key=key).category == "configuration"


def run_cli(argv, transport, environ=None):
    output = io.StringIO()
    code = generation.main(
        argv,
        environ={"KUBETEE_API_KEY": KEY} if environ is None else environ,
        transport=transport,
        stdout=output,
    )
    lines = output.getvalue().splitlines()
    assert len(lines) == 1
    assert KEY not in output.getvalue()
    return code, json.loads(lines[0])


def test_cli_quote_then_create_wait_and_download(tmp_path):
    transport = FakeTransport()
    transport.add_prices()
    transport.add_prices()
    transport.add_json("POST", VIDEOS, video_object())
    transport.add_json("GET", f"{VIDEOS}/video_synthetic-1", video_object("completed"))
    transport.add("GET", f"{VIDEOS}/video_synthetic-1/content", b"\x00\x00\x00\x18ftypmp42")
    reference = write_image(tmp_path, "first.png")

    code, quote = run_cli(["video-quote", "--seconds", "6"], transport, environ={})
    assert (code, quote["estimated_cost_usd"]) == (0, 1.5)
    create = [
        "video-create",
        "--seconds",
        "6",
        "--prompt",
        "p",
        "--approved-cost-usd",
        "1.5",
        "--aspect-ratio",
        "1:1",
        "--reference",
        reference,
        "--approved-model",
        quote["model"],
    ]
    assert (quote["model"], quote["model_source"]) == (VIDEO_ID, "catalog")
    code, created = run_cli(create, transport)
    assert (code, created["video_id"], created["model"]) == (0, "video_synthetic-1", VIDEO_ID)
    code, waited = run_cli(["video-wait", "--id", "video_synthetic-1"], transport)
    assert (code, waited["status"]) == (0, "completed")
    output = tmp_path / "clip.mp4"
    code, saved = run_cli(
        ["video-download", "--id", "video_synthetic-1", "--output", str(output)], transport
    )
    assert (code, saved["bytes"]) == (0, 12)
    assert transport.methods().count(("POST", VIDEOS)) == 1


def test_cli_refusals_exit_2_with_one_json_object_and_no_billable_request(tmp_path):
    transport = FakeTransport()
    transport.add_prices()
    request_file = tmp_path / "request.json"
    request_file.write_text(json.dumps(SYSTEMONE_BODY), encoding="utf-8")

    code, result = run_cli(
        ["video-create", "--seconds", "6", "--prompt", "p", "--aspect-ratio", "1:1"], transport
    )
    assert (code, result["error"]["category"]) == (2, "approval_required")
    code, result = run_cli(["video-create", "--seconds", "2", "--prompt", "p"], transport)
    assert (code, result["error"]["category"]) == (2, "usage")
    decide = ["decide", "--route", "systemone", "--request-file", str(request_file)]
    code, result = run_cli(decide, transport)
    assert (code, result["error"]["category"]) == (2, "approval_required")
    code, result = run_cli(
        ["image-generate", "--prompt", "p", "--output-dir", str(tmp_path)], transport
    )
    assert (code, result["error"]["category"]) == (2, "approval_required")
    code, result = run_cli(["video-status", "--id", "video_synthetic-1"], transport, environ={})
    assert (code, result["error"]["category"]) == (2, "configuration")
    code, result = run_cli(["models"], transport)
    assert (code, result["error"]["category"]) == (2, "usage")
    assert transport.methods() == [("GET", PRICING)]


def test_cli_decide_and_price_kinds(tmp_path):
    transport = FakeTransport()
    for _ in range(5):
        transport.add_prices()
    transport.add_json("POST", f"{BASE}/systemone", {"answers": SYSTEMONE_ANSWERS})
    request_file = tmp_path / "request.json"
    request_file.write_text(json.dumps(SYSTEMONE_BODY), encoding="utf-8")

    assert run_cli(["price", "--kind", "video"], transport)[1]["usd_per_second"] == 0.25
    assert run_cli(["price", "--kind", "image"], transport)[1]["usd_per_image"] == 0.5
    assert run_cli(["price", "--kind", "decision"], transport)[1]["usd_per_input_token"] == 0.001
    decide = ["decide", "--approve-billable", "--route", "systemone", "--request-file"]
    code, result = run_cli([*decide, str(request_file)], transport)
    # The model was resolved but the user was not shown it: nothing billable is sent.
    assert (code, result["error"]["category"]) == (2, "approval_required")
    assert DECISION_ID in result["error"]["message"]
    assert ("POST", f"{BASE}/systemone") not in transport.methods()
    decide = [*decide[:1], "--approved-model", DECISION_ID, *decide[1:]]
    code, result = run_cli([*decide, str(request_file)], transport)
    assert (code, result["answer_count"], result["model"]) == (0, 3, DECISION_ID)
    request_file.write_text('{"state": "x", "state": "y"}', encoding="utf-8")
    code, result = run_cli([*decide, str(request_file)], transport)
    assert (code, result["error"]["category"]) == (2, "usage")


# --- review fixes in 0.1.1 ---------------------------------------------------


@pytest.mark.parametrize(
    "name, content",
    [
        ("a.png", JPEG),
        ("a.jpg", PNG),
        ("a.jpeg", WEBP),
        ("a.webp", PNG),
        ("a.png", b"not an image at all"),
        ("a.webp", b"RIFF\x10\x00\x00\x00WAVE"),
    ],
)
def test_uploads_whose_content_does_not_match_the_extension_are_refused(tmp_path, name, content):
    error = error_of(generation.load_uploads, [write_image(tmp_path, name, content)])

    assert error.category == "usage" and "nothing was uploaded" in error.message


def test_upload_types_are_taken_from_matching_content(tmp_path):
    paths = [write_image(tmp_path, name) for name in ("a.png", "b.jpg", "c.jpeg", "d.webp")]

    uploads = generation.load_uploads(paths)

    assert [(upload.filename, upload.content_type) for upload in uploads] == [
        ("reference-0.png", "image/png"),
        ("reference-1.jpg", "image/jpeg"),
        ("reference-2.jpg", "image/jpeg"),
        ("reference-3.webp", "image/webp"),
    ]


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFO fixture")
def test_a_fifo_input_is_refused_at_once_instead_of_blocking(tmp_path):
    fifo = tmp_path / "pipe.png"
    os.mkfifo(fifo)
    request_fifo = tmp_path / "request.json"
    os.mkfifo(request_fifo)

    upload = error_of(generation.load_uploads, [str(fifo)])
    code, result = run_cli(
        [
            "decide",
            "--approve-billable",
            "--route",
            "systemone",
            "--request-file",
            str(request_fifo),
        ],
        FakeTransport(),
    )

    assert upload.category == "usage" and "regular file" in upload.message
    assert (code, result["error"]["category"]) == (2, "usage")
    assert "regular file" in result["error"]["message"]


def test_a_directory_input_is_refused(tmp_path):
    directory = tmp_path / "folder.png"
    directory.mkdir()

    assert error_of(generation.load_uploads, [str(directory)]).category == "usage"


@pytest.mark.parametrize(
    "existing, count, prefix",
    [
        ("image-0.png", 1, "image"),
        ("image-0.jpg", 1, "image"),
        ("image-1.jpg", 2, "image"),
        ("shot-0.png", 1, "shot"),
    ],
)
def test_existing_output_names_are_refused_before_the_billable_image_request(
    tmp_path, existing, count, prefix
):
    (tmp_path / existing).write_bytes(b"keep")
    transport = FakeTransport()
    client = make_client(transport)
    upload = generation.Upload("reference-0.png", "image/png", PNG)
    options = {"approve_billable": True, "count": count, "prefix": prefix}

    generated = error_of(client.image_generate, "p", str(tmp_path), **options)
    edited = error_of(client.image_edit, "p", [upload], str(tmp_path), **options)

    for error in (generated, edited):
        assert error.category == "usage" and "nothing was sent" in error.message
        assert existing in error.message
    assert transport.calls == []
    assert (tmp_path / existing).read_bytes() == b"keep"


def test_names_outside_the_requested_range_or_prefix_do_not_block_the_request(tmp_path):
    for name in ("image-1.png", "edit-0.png", "image-0.webp", "other.png"):
        (tmp_path / name).write_bytes(b"keep")
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))

    result = make_client(transport).image_generate("p", str(tmp_path), approve_billable=True)

    assert result["image_count"] == 1
    assert (tmp_path / "image-0.png").read_bytes() == PNG


def test_an_extra_returned_image_still_cannot_overwrite_an_existing_file(tmp_path):
    (tmp_path / "image-1.png").write_bytes(b"keep")
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG, PNG))

    result = make_client(transport).image_generate("p", str(tmp_path), approve_billable=True)

    # One image was requested and its name was checked; the second is not written at all.
    assert result["image_count"] == 1 and result["extra_images_skipped"] == 1
    assert [Path(item["path"]).name for item in result["images"]] == ["image-0.png"]
    assert (tmp_path / "image-1.png").read_bytes() == b"keep"
    assert sorted(path.name for path in tmp_path.iterdir()) == ["image-0.png", "image-1.png"]


@pytest.mark.parametrize("operation", ["image_generate", "image_edit"])
def test_images_beyond_the_requested_count_are_skipped_not_written(tmp_path, operation):
    transport = FakeTransport()
    route = "generations" if operation == "image_generate" else "edits"
    # The third entry is not even decoded: an extra image cannot fail a paid request.
    payload = image_payload(PNG, JPEG)
    payload["data"].append({"b64_json": "not base64!"})
    transport.add_json("POST", f"{BASE}/images/{route}", payload)
    client = make_client(transport)
    arguments = (
        ("p", str(tmp_path))
        if operation == "image_generate"
        else (
            "p",
            [generation.Upload("input.png", "image/png", PNG)],
            str(tmp_path),
        )
    )

    result = getattr(client, operation)(*arguments, approve_billable=True, count=2)

    assert result["image_count"] == 2 and result["extra_images_skipped"] == 1
    assert len(list(tmp_path.iterdir())) == 2


def test_no_image_is_reported_skipped_when_the_count_matches(tmp_path):
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))

    result = make_client(transport).image_generate("p", str(tmp_path), approve_billable=True)

    assert result["extra_images_skipped"] == 0


@pytest.mark.parametrize("route", ["systemone", "decisions"])
@pytest.mark.parametrize(
    "extra", [{"temperature": 0}, {"metadata": {}}, {"user": None}, {"input_file": "x"}]
)
def test_decision_requests_with_an_undocumented_key_are_refused_before_any_request(route, extra):
    body = {**(SYSTEMONE_BODY if route == "systemone" else DECISIONS_BODY), **extra}
    transport = FakeTransport()

    error = error_of(make_client(transport).decide, route, body, approve_billable=True)

    assert error.category == "usage"
    assert next(iter(extra)) in error.message
    assert transport.calls == []


@pytest.mark.parametrize("route", ["systemone", "decisions"])
def test_the_other_routes_subject_key_is_not_forwarded(route):
    body = dict(SYSTEMONE_BODY if route == "systemone" else DECISIONS_BODY)
    body["input" if route == "systemone" else "state"] = "text"
    transport = FakeTransport()

    error = error_of(make_client(transport).decide, route, body, approve_billable=True)

    assert error.category == "usage" and transport.calls == []


@pytest.mark.parametrize("route", ["systemone", "decisions"])
def test_documented_decision_keys_are_sent_and_nothing_else(route):
    source = SYSTEMONE_BODY if route == "systemone" else DECISIONS_BODY
    body = {**source, "model": DECISION_ID, "stream": False}
    answers = SYSTEMONE_ANSWERS if route == "systemone" else [{"probability": 0.5}]
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/{route}", {"answers": answers})

    make_client(transport).decide(route, body, approve_billable=True)

    sent = json.loads(transport.calls[0][0].data)
    # `stream` is not a field of either route, so a false value is not forwarded.
    assert set(sent) == set(source) | {"model"}


def test_score_answers_with_a_fraction_and_unlisted_fields_pass_through_unchanged():
    answers = {
        "frustration": {
            "score": 0.6928,
            "confidence": 0.9,
            "legend": {"0": "calm"},
            "probabilities": {"calm": 0.1, "angry": 0.9},
        }
    }
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/systemone", {"answers": answers})

    result = make_client(transport).decide("systemone", SYSTEMONE_BODY, approve_billable=True)

    assert result["answers"] == answers


@pytest.mark.parametrize("route", ["systemone", "decisions"])
@pytest.mark.parametrize("stream", [True, 1, "true"])
def test_streamed_decision_requests_are_refused_before_any_request(route, stream):
    body = {**(SYSTEMONE_BODY if route == "systemone" else DECISIONS_BODY), "stream": stream}
    transport = FakeTransport()

    error = error_of(make_client(transport).decide, route, body, approve_billable=True)

    assert error.category == "usage" and "not streamed" in error.message
    assert transport.calls == []


def test_stream_false_is_accepted_and_left_out_of_the_request():
    transport = FakeTransport()
    transport.add_json("POST", f"{BASE}/systemone", {"answers": SYSTEMONE_ANSWERS})

    make_client(transport).decide(
        "systemone", {**SYSTEMONE_BODY, "stream": False}, approve_billable=True
    )

    assert "stream" not in json.loads(transport.calls[0][0].data)


@pytest.mark.parametrize(
    "extra", [{"prompt_cache_key": "k"}, {"prompt_cache_options": {}}, {"safety_identifier": "u"}]
)
def test_gateway_fields_this_client_does_not_account_for_are_refused(extra):
    transport = FakeTransport()

    error = error_of(
        make_client(transport).decide,
        "decisions",
        {**DECISIONS_BODY, **extra},
        approve_billable=True,
    )

    assert error.category == "usage" and transport.calls == []


def test_the_three_packages_declare_identical_permissions_and_say_which_commands_they_use():
    import yaml

    declared = {}
    for name in SKILLS:
        document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
        declared[name] = yaml.safe_load(document.split("---", 2)[1])["permissions"]
        assert "The bundled client is the same file in the video, image and decision skills" in (
            document
        )
        assert "This skill uses only its" in document
    assert len({tuple(grants) for grants in declared.values()}) == 1
    grants = declared["kubetee-decisions"]
    assert [grant.split(":", 1)[0] for grant in grants] == [
        "environment",
        "network",
        "file_read",
        "file_write",
    ]
    assert "images" in grants[2] and "JSON request file" in grants[2]
    assert "video file" in grants[3] and "image files" in grants[3]


def test_documents_state_the_0_1_1_behaviours():
    video = (REPO_ROOT / "skills" / "kubetee-video-generation" / "SKILL.md").read_text("utf-8")
    image = (REPO_ROOT / "skills" / "kubetee-image-generation" / "SKILL.md").read_text("utf-8")
    decisions = (REPO_ROOT / "skills" / "kubetee-decisions" / "SKILL.md").read_text("utf-8")

    assert "a mistyped or cut-off ID gives the same error" in video
    assert "never create a new job because of it" in video
    assert "checks that no name it could write" in image
    assert "refuses `stream`" in decisions
    for document in (video, image):
        assert "regular file whose content matches its extension" in document


# --- packages and documents -------------------------------------------------


def test_client_source_is_standard_library_only_without_shell_or_admin_routes():
    source = (REPO_ROOT / "shared" / "kubetee_generation_client.py").read_text(encoding="utf-8")

    assert "subprocess" not in source and "os.system" not in source
    for route in ("/model/", "/key/", "/user/", "/team/", "/model_group/"):
        assert route not in source
    assert "TLSVersion.TLSv1_3" in source
    assert not MODEL_ID_SHAPE.search(source)
    assert not re.search(r"\$\s?\d", source)


@pytest.mark.parametrize("name", SKILLS)
def test_packaged_client_is_an_exact_copy_and_the_skill_packages_reproducibly(tmp_path, name):
    canonical = (REPO_ROOT / "shared" / "kubetee_generation_client.py").read_bytes()
    packaged = REPO_ROOT / "skills" / name / "scripts" / "kubetee_generation.py"

    assert packaged.read_bytes() == canonical
    assert [skill.name for skill in validate_repository(REPO_ROOT, name)] == [name]
    first = package_skills(REPO_ROOT, tmp_path / "first", name)[0]
    second = package_skills(REPO_ROOT, tmp_path / "second", name)[0]
    assert first.path.read_bytes() == second.path.read_bytes()
    with zipfile.ZipFile(first.path) as archive:
        assert archive.namelist() == ["SKILL.md", "scripts/kubetee_generation.py"]
        assert archive.read("scripts/kubetee_generation.py") == canonical


LICENCE_SECTION = (
    "\nRequired Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)\n"
    "\nThis package is licensed under the PolyForm Shield License 1.0.0:\n"
    "<https://polyformproject.org/licenses/shield/1.0.0>.\n"
)


@pytest.mark.parametrize("name", SKILLS)
def test_skill_documents_follow_the_client_package_contract(name):
    import yaml

    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    frontmatter = yaml.safe_load(document.split("---", 2)[1])

    assert len(document.splitlines()) < 150
    assert frontmatter["name"] == name
    assert frontmatter["license"] == "PolyForm-Shield-1.0.0"
    assert frontmatter["compatibility"]
    version = GENERATION_VERSIONS[name]
    assert frontmatter["metadata"] == {"author": "KubeTEE-AI", "version": version}
    assert frontmatter["allowed-tools"] == "Read, Glob, Grep"
    assert [grant.split(":", 1)[0] for grant in frontmatter["permissions"]][:2] == [
        "environment",
        "network",
    ]
    assert "KUBETEE_API_KEY" in document
    assert "scripts/kubetee_generation.py" in document
    assert "https://llm.kubetee.ai/gamma/pricing.json" in document
    assert "Never quote a price or a model from memory" in document
    assert "explicit yes" in document
    assert "kubetee-attestation-verification" in document
    assert "Custom HTTP and HTTPS bases are restricted to loopback hosts" in document
    # Public files: no hard-coded price, no other model, no other host.
    assert not re.search(r"\$\s?\d|\d\s?(USD|usd)\b|\bcents?\b", document)
    assert not MODEL_ID_SHAPE.search(document)
    assert "This skill names no model" in document
    assert "--approved-model APPROVED_MODEL" in document
    assert "`model_source`" in document and "The client never picks one" in document
    assert "never sent with a model" in document
    # The closing licence section names the licensor's site and the terms'
    # URL; neither is fetched. It must be exactly that text, and nothing
    # before it may name another host.
    body, _, licence = document.partition("\n## License\n")
    assert licence == LICENCE_SECTION
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", body))
    assert hosts <= {"llm.kubetee.ai"}
    for route in ("/model/info", "/model_group/info", "/v1/v1", "/public/v1/model_hub"):
        assert route not in document


def test_video_document_states_the_cost_gate_and_the_api_facts():
    document = (REPO_ROOT / "skills" / "kubetee-video-generation" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    for fact in (
        "billed per second of output",
        "Durations under 4 seconds are not supported",
        "`estimated_cost_usd`, and wait for an explicit yes",
        "`GET /v1/videos` (listing jobs) returns 404",
        "`GET /v1/videos/{id}/content`",
        "`input_references` file part",
        "never create it a second time",
    ):
        assert fact in document
    assert "charged when it is accepted" in document and "is still charged" in document
    assert "`--aspect-ratio` is required" in document
    for absent in ("extra_params", "fl2va", "ref2va", "first frame", "last frame"):
        assert absent not in document
    assert "through the command line a job the service rejected after accepting it" in document


def test_image_and_decision_documents_state_their_response_facts():
    image = (REPO_ROOT / "skills" / "kubetee-image-generation" / "SKILL.md").read_text(
        encoding="utf-8"
    )
    decisions = (REPO_ROOT / "skills" / "kubetee-decisions" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    for fact in ("billed per image", "`POST /v1/images/generations`", "`POST /v1/images/edits`"):
        assert fact in image
    assert "tens of megabytes" in image and "Do not print, paste, or load" in image
    for fact in ("`POST /v1/systemone`", "`POST /v1/decisions`", "text only", "`response_model`"):
        assert fact in decisions
    assert "provenance" not in decisions
    # The score is described as returned, with no invented scale.
    assert "the score is a level index" not in decisions and "can be a fraction" in decisions
    assert "| `confidence`, `legend` |" in decisions and "not confirmed here" in decisions
    assert "refuses any other key" in decisions
    assert "`extra_images_skipped`" in image
    assert "`partial_coverage: true`" in decisions and "still billed" in decisions
    # Not every model reports coverage, on either route: null is "unknown", never "covered".
    assert "`null` means that nothing was reported, not that the text was covered" in decisions
    assert "use `systemone` when the text may be very long" not in decisions
    assert "the selected `choice` and `usage`." in decisions
    assert "It is not the ID you requested" not in decisions


@pytest.mark.parametrize("name", SKILLS)
def test_compatibility_matrix_and_readme_list_each_new_skill(name):
    compatibility = (REPO_ROOT / "docs" / "COMPATIBILITY.md").read_text(encoding="utf-8")
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    assert f"| `{name}` | {GENERATION_VERSIONS[name]} |" in compatibility
    assert f"| `{name}` | 0.1.3 |" in compatibility
    assert f"| `{name}` | 0.1.2 |" in compatibility
    assert f"| `{name}` | 0.1.1 |" in compatibility
    # The released version stays listed as what the Hub serves.
    assert f"| `{name}` | 0.1.0 |" in compatibility
    assert f"| `{name}` |" in readme


@pytest.mark.parametrize("name", SKILLS)
def test_declared_file_permissions_match_file_access_a_static_scanner_can_see(name):
    import yaml

    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    grants = yaml.safe_load(document.split("---", 2)[1])["permissions"]
    packaged = REPO_ROOT / "skills" / name / "scripts" / "kubetee_generation.py"
    source = packaged.read_text(encoding="utf-8")

    # Every package ships the whole client, so each one declares both file capabilities.
    assert [grant.split(":", 1)[0] for grant in grants][2:] == ["file_read", "file_write"]
    # SkillSpector's least-privilege check sees open(..., "<mode ending in r, w or a>").
    assert re.search(r"open\s*\([^)]*['\"][^'\"]*r['\"]", source)
    assert re.search(r"open\s*\([^)]*['\"][^'\"]*[wa]['\"]", source)
    # No example may name a local path that is not in the package.
    assert not re.search(r"(?<![\w/])\./\w", document)


def test_image_document_names_both_output_extensions():
    document = (REPO_ROOT / "skills" / "kubetee-image-generation" / "SKILL.md").read_text(
        encoding="utf-8"
    )

    assert "`png` or `jpg`" in document
    assert "PREFIX-INDEX.png" not in document


# --- the model is resolved by kind from the price list, never written here ----


def packaged_text_files():
    roots = [REPO_ROOT / "skills", REPO_ROOT / "shared"]
    for root in roots:
        for path in sorted(root.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                yield path


def test_no_package_or_shared_file_names_a_model_a_vendor_or_a_product():
    checked = 0
    for path in packaged_text_files():
        text = path.read_text(encoding="utf-8")
        checked += 1
        relative = path.relative_to(REPO_ROOT)
        ids = set(MODEL_ID_SHAPE.findall(text))
        if relative in (AUTO_ROUTING_DOCUMENT, PLATFORM_GUIDE):
            ids.discard(AUTO_ROUTING_ID)
        assert not ids, f"{relative} carries a model ID: {sorted(ids)}"
        found = PRODUCT_NAMES.search(text)
        assert not found, f"{relative} names a product: {found.group(0)}"
    # All eight packages and the two shared clients were read.
    assert checked >= 16
    assert {path.parts[-3] for path in packaged_text_files() if path.name == "SKILL.md"} == {
        "skills"
    }
    assert len([path for path in packaged_text_files() if path.name == "SKILL.md"]) == 8


def test_model_discovery_offers_auto_routing_as_a_choice_never_as_a_default():
    document = (REPO_ROOT / AUTO_ROUTING_DOCUMENT).read_text(encoding="utf-8")
    section = document.split("## When the user does not want to pick a model", 1)[1]
    section = " ".join(section.split("\n## ", 1)[0].split())

    assert AUTO_ROUTING_ID in section
    assert "only when `model_ids` lists it" in section
    assert "the price of the model that answers" in section
    assert "`x-litellm-complexity-router-tier`" in section
    assert "`X-KubeTEE-Proof: 1`" in section


def test_model_discovery_ties_the_tee_statement_to_the_id_and_the_mode_to_a_route():
    document = (REPO_ROOT / AUTO_ROUTING_DOCUMENT).read_text(encoding="utf-8")
    section = document.split("## What an ID and its mode tell you", 1)[1]
    section = " ".join(section.split("\n## ", 1)[0].split())

    assert "An ID that ends in `-tee` names a model that runs in a TEE" in section
    assert "For any other ID, do not say that it does" in section
    for mode, route in (
        ("chat", "/v1/chat/completions"),
        ("embedding", "/v1/embeddings"),
        ("decisions", "/v1/decisions"),
    ):
        assert f"| `{mode}` | `POST {route}`" in section
    assert "never a chat request" in section and "`dimensions`" in section
    for skill in SKILLS:
        assert f"`{skill}`" in section


@pytest.mark.parametrize("name", ["kubetee-image-generation", "kubetee-decisions"])
def test_documents_say_what_to_pass_when_the_list_has_several_models(name):
    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")

    assert "when it has several, the user chooses" in document
    assert "`--model ID` in place of `--approved-model`" in document


def test_readme_describes_the_skills_by_kind_not_by_product():
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")

    assert not MODEL_ID_SHAPE.search(readme) and not PRODUCT_NAMES.search(readme)
    # Not every model runs in a TEE: the name says which ones do.
    assert "confidential inference services" not in readme
    assert "name ends in `-tee`" in readme


@pytest.mark.parametrize("name", SKILLS)
def test_descriptions_name_the_service_by_kind(name):
    import yaml

    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")
    description = yaml.safe_load(document.split("---", 2)[1])["description"]

    assert "through the KubeTEE gateway" in description
    assert not PRODUCT_NAMES.search(description)


@pytest.mark.parametrize(
    "kind, model", [("video", VIDEO_ID), ("image", IMAGE_ID), ("decision", DECISION_ID)]
)
def test_the_one_public_model_of_a_kind_is_resolved_and_shown_by_the_price_step(kind, model):
    transport = FakeTransport()
    transport.add_prices()

    result = strict_client(transport, key=None).price(kind)

    assert (result["kind"], result["model"], result["model_source"]) == (kind, model, "catalog")
    assert result["listed"] is True
    # One keyless request gave both the ID and its price.
    assert transport.methods() == [("GET", PRICING)]
    assert transport.calls[0][0].get_header("Authorization") is None


def test_a_renamed_model_is_followed_without_any_change_to_the_client(tmp_path):
    renamed = "other-vendor/image-two"
    transport = FakeTransport()
    for _ in range(2):
        transport.add_json(
            "GET",
            PRICING,
            price_document(
                {renamed: {"output_cost_per_image": 0.5}}, {renamed: "image_generation"}
            ),
        )
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))
    client = strict_client(transport)

    shown = client.price("image")["model"]
    result = client.image_generate("p", str(tmp_path), approve_billable=True, approved_model=shown)

    assert shown == renamed and result["model"] == renamed
    assert json.loads(transport.calls[-1][0].data)["model"] == renamed


@pytest.mark.parametrize("kind", ["video", "image", "decision"])
def test_no_model_of_the_kind_is_an_error_that_names_the_list(kind):
    transport = FakeTransport()
    transport.add_json(
        "GET", PRICING, price_document({"acme/chat-one": {}}, {"acme/chat-one": "chat"})
    )

    error = error_of(strict_client(transport).price, kind)

    assert error.category == "response"
    assert PRICING in error.message and "nothing was sent" in error.message


def test_several_models_of_the_kind_are_listed_and_never_chosen_between(tmp_path):
    second = "acme/image-two"
    prices = {IMAGE_ID: {"output_cost_per_image": 0.5}, second: {"output_cost_per_image": 0.1}}
    modes = {IMAGE_ID: "image_generation", second: "image_generation"}
    transport = FakeTransport()
    for _ in range(3):
        transport.add_json("GET", PRICING, price_document(prices, modes))
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))
    client = strict_client(transport)

    error = error_of(client.price, "image")
    assert error.category == "usage"
    assert IMAGE_ID in error.message and second in error.message and "--model" in error.message
    assert PRICING in error.message

    # Not even an approval makes the client choose.
    error = error_of(
        client.image_generate, "p", str(tmp_path), approve_billable=True, approved_model=second
    )
    assert error.category == "usage"
    assert ("POST", f"{BASE}/images/generations") not in transport.methods()

    result = client.image_generate("p", str(tmp_path), approve_billable=True, model=second)
    assert (result["model"], result["model_source"]) == (second, "argument")
    assert json.loads(transport.calls[-1][0].data)["model"] == second


def test_an_explicit_model_of_another_kind_is_refused_before_any_charged_request(tmp_path):
    transport = FakeTransport()
    for _ in range(4):
        transport.add_prices()
    client = strict_client(transport)

    for call in (
        lambda: client.price("image", VIDEO_ID),
        lambda: client.image_generate("p", str(tmp_path), approve_billable=True, model=VIDEO_ID),
        lambda: client.video_create("p", 6, aspect_ratio="1:1", model=IMAGE_ID),
        lambda: client.decide("systemone", SYSTEMONE_BODY, approve_billable=True, model=IMAGE_ID),
    ):
        error = error_of(call)
        assert error.category == "usage" and "is listed as kind" in error.message
    assert transport.methods() == [("GET", PRICING)] * 4


def test_an_explicit_listed_model_is_sent_as_written(tmp_path):
    transport = FakeTransport()
    transport.add_prices()
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))

    result = strict_client(transport).image_generate(
        "p", str(tmp_path), approve_billable=True, model=IMAGE_ID
    )

    assert (result["model"], result["model_source"]) == (IMAGE_ID, "argument")
    assert json.loads(transport.calls[-1][0].data)["model"] == IMAGE_ID


@pytest.mark.parametrize("model", ["", " acme/x", "acme/x y", "a" * 201, "acme/x\n", 7])
def test_an_unusable_explicit_model_is_refused(model):
    transport = FakeTransport()
    transport.add_prices()

    assert error_of(strict_client(transport).price, "image", model).category == "usage"


def charged_calls(client, tmp_path, **options):
    return {
        "video": lambda: client.video_create(
            "p", 6, aspect_ratio="1:1", approved_cost_usd=1.5, **options
        ),
        "image": lambda: client.image_generate(
            "p", str(tmp_path), approve_billable=True, **options
        ),
        "edit": lambda: client.image_edit(
            "p",
            [generation.Upload("input.png", "image/png", PNG)],
            str(tmp_path),
            approve_billable=True,
            **options,
        ),
        "decide": lambda: client.decide(
            "systemone", SYSTEMONE_BODY, approve_billable=True, **options
        ),
    }


CHARGED_POSTS = {
    "video": VIDEOS,
    "image": f"{BASE}/images/generations",
    "edit": f"{BASE}/images/edits",
    "decide": f"{BASE}/systemone",
}
CHARGED_MODELS = {"video": VIDEO_ID, "image": IMAGE_ID, "edit": IMAGE_ID, "decide": DECISION_ID}


@pytest.mark.parametrize("name", CHARGED_POSTS)
@pytest.mark.parametrize("approved", [None, "acme/another", ""])
def test_a_charged_request_is_not_sent_with_a_model_the_user_was_not_shown(
    tmp_path, name, approved
):
    transport = FakeTransport()
    transport.add_prices()
    client = strict_client(transport)

    error = error_of(charged_calls(client, tmp_path, approved_model=approved)[name])

    assert error.category == "approval_required"
    assert f"--approved-model {CHARGED_MODELS[name]}" in error.message
    assert transport.methods() == [("GET", PRICING)]


@pytest.mark.parametrize("name", CHARGED_POSTS)
def test_a_charged_request_reads_the_list_once_keyless_and_sends_the_shown_model(tmp_path, name):
    transport = FakeTransport()
    transport.add_prices()
    reply = {
        "video": video_object(),
        "image": image_payload(PNG),
        "edit": image_payload(PNG),
        "decide": {"answers": SYSTEMONE_ANSWERS},
    }[name]
    transport.add_json("POST", CHARGED_POSTS[name], reply)
    client = strict_client(transport)

    result = charged_calls(client, tmp_path, approved_model=CHARGED_MODELS[name])[name]()

    assert (result["model"], result["model_source"]) == (CHARGED_MODELS[name], "catalog")
    # Exactly one list read, before the charged request, and nothing after it.
    assert transport.methods() == [("GET", PRICING), ("POST", CHARGED_POSTS[name])]
    catalog, charged = (call[0] for call in transport.calls)
    assert catalog.get_header("Authorization") is None
    assert charged.get_header("Authorization") == f"Bearer {KEY}"
    assert CHARGED_MODELS[name].encode() in charged.data


@pytest.mark.parametrize("name", CHARGED_POSTS)
@pytest.mark.parametrize(
    "failure",
    [
        {"status": 503, "body": b"{}"},
        {"body": b"not json"},
        {"body": b"[]"},
        {"body": b'{"models":{}}'},
        {"exception": OSError("synthetic")},
    ],
)
def test_a_list_that_cannot_be_read_or_parsed_stops_every_charged_request(tmp_path, name, failure):
    transport = FakeTransport()
    transport.add("GET", PRICING, **failure)
    client = strict_client(transport)

    for options in ({"approved_model": CHARGED_MODELS[name]}, {"model": CHARGED_MODELS[name]}):
        transport.replies[("GET", PRICING)] or transport.add("GET", PRICING, **failure)
        error = error_of(charged_calls(client, tmp_path, **options)[name])
        assert error.category not in {"usage", "approval_required"}
    assert set(transport.methods()) == {("GET", PRICING)}


def test_model_and_approved_model_that_disagree_are_refused(tmp_path):
    transport = FakeTransport()
    transport.add_prices()

    error = error_of(
        strict_client(transport).image_generate,
        "p",
        str(tmp_path),
        approve_billable=True,
        model=IMAGE_ID,
        approved_model="acme/another",
    )

    assert error.category == "usage"
    assert transport.methods() == [("GET", PRICING)]


def test_a_model_in_the_request_file_is_the_users_choice_and_must_agree_with_the_flag():
    transport = FakeTransport()
    transport.add_prices()
    transport.add_json("POST", f"{BASE}/systemone", {"answers": SYSTEMONE_ANSWERS})
    client = strict_client(transport)
    body = {**SYSTEMONE_BODY, "model": DECISION_ID}

    error = error_of(client.decide, "systemone", body, approve_billable=True, model="acme/another")
    assert error.category == "usage" and transport.calls == []

    result = client.decide("systemone", body, approve_billable=True)
    assert (result["model"], result["model_source"]) == (DECISION_ID, "argument")


def test_cli_model_options_reach_the_client(tmp_path):
    transport = FakeTransport()
    for _ in range(3):
        transport.add_prices()
    transport.add_json("POST", f"{BASE}/images/generations", image_payload(PNG))
    generate = ["image-generate", "--approve-billable", "--prompt", "p", "--output-dir"]

    code, shown = run_cli(["price", "--kind", "image"], transport, environ={})
    assert (code, shown["model"], shown["model_source"]) == (0, IMAGE_ID, "catalog")
    code, refused = run_cli([*generate, str(tmp_path)], transport)
    assert (code, refused["error"]["category"]) == (2, "approval_required")
    code, result = run_cli(
        [*generate, str(tmp_path), "--approved-model", shown["model"]], transport
    )
    assert (code, result["model"]) == (0, IMAGE_ID)
    code, quote = run_cli(
        ["video-quote", "--seconds", "6", "--model", "acme/unlisted"], FakeTransport(), environ={}
    )
    assert (code, quote["model"], quote["listed"]) == (0, "acme/unlisted", False)


# --- review of the resolution: odd list entries, and models with no price ----

ODD_ENTRIES = [
    {"model": "acme/x y", "mode": "chat"},
    {"model": "acme/*", "mode": "image_generation"},
    {"model": "acme/odd-kind", "mode": 7},
    {"model": 5, "mode": "decisions"},
    "not-an-entry",
]


@pytest.mark.parametrize(
    "kind, model", [("video", VIDEO_ID), ("image", IMAGE_ID), ("decision", DECISION_ID)]
)
def test_odd_entries_in_the_list_are_ignored_and_counted_not_fatal(kind, model):
    document = price_document()
    document["models"] = [*ODD_ENTRIES, *document["models"]]
    transport = FakeTransport()
    transport.add_json("GET", PRICING, document)

    result = strict_client(transport).price(kind)

    assert (result["model"], result["model_source"]) == (model, "catalog")
    assert result["catalog_entries_ignored"] == len(ODD_ENTRIES)
    assert result["price_list"] == PRICING


def test_a_clean_list_reports_no_ignored_entry():
    transport = FakeTransport()
    transport.add_prices()

    assert strict_client(transport).price("video")["catalog_entries_ignored"] == 0


def test_one_id_under_two_kinds_is_ignored_and_the_other_kinds_still_resolve():
    document = price_document()
    document["models"].append({"model": IMAGE_ID, "mode": "chat", "usd_per_token": []})
    transport = FakeTransport()
    transport.add_json("GET", PRICING, document)
    transport.add_json("GET", PRICING, document)
    client = strict_client(transport)

    assert client.price("video")["model"] == VIDEO_ID
    error = error_of(client.price, "image")
    assert error.category == "response"
    assert "--model" in error.message and PRICING in error.message
    assert "unreadable entries were ignored" in error.message


def test_a_kind_whose_only_entry_is_odd_fails_with_a_next_step():
    transport = FakeTransport()
    transport.add_json("GET", PRICING, {"models": ODD_ENTRIES})

    error = error_of(strict_client(transport).price, "image")

    assert error.category == "response"
    assert PRICING in error.message and "--model" in error.message
    assert f"{len(ODD_ENTRIES)} unreadable entries were ignored" in error.message


@pytest.mark.parametrize("name", CHARGED_POSTS)
@pytest.mark.parametrize(
    "prices",
    [
        # Not in the list at all.
        None,
        # In the list, with no price.
        {"acme/unpriced": {}},
    ],
)
def test_a_charged_request_for_a_model_with_no_published_price_is_refused(tmp_path, name, prices):
    transport = FakeTransport()
    kinds = {
        "acme/unpriced": generation.KIND_MODES[
            {"edit": "image", "decide": "decision"}.get(name, name)
        ]
    }
    transport.add_json("GET", PRICING, price_document(prices, kinds if prices else None))
    client = strict_client(transport)
    options = {"model": "acme/unpriced"}
    calls = charged_calls(client, tmp_path, **options)
    if name == "video":
        calls["video"] = lambda: client.video_create(
            "p", 6, aspect_ratio="1:1", approve_unpublished_price=True, **options
        )

    error = error_of(calls[name])

    assert error.category == "usage"
    assert "no price in the public price list" in error.message and PRICING in error.message
    assert transport.methods() == [("GET", PRICING)]


def test_the_price_step_still_reports_an_unlisted_model_without_sending_anything():
    transport = FakeTransport()
    transport.add_prices()

    result = strict_client(transport, key=None).price("image", "acme/unpriced")

    assert (result["listed"], result["usd_per_image"]) == (False, None)


@pytest.mark.parametrize("name", SKILLS)
def test_documents_say_an_unpriced_model_is_refused_as_the_client_does(name):
    document = (REPO_ROOT / "skills" / name / "SKILL.md").read_text(encoding="utf-8")

    assert "If `listed` is false, the list at" in document
    assert "use a model that list prices" in document
    assert "Submit only if the user accepts an unknown cost" not in document
    if name == "kubetee-video-generation":
        assert "never makes the client submit a job for a model the list does not price" in document
    else:
        assert "--approve-unpublished-price" not in document

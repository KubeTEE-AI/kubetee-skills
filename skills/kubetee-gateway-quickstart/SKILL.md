---
name: kubetee-gateway-quickstart
description: Check gateway access and run an explicit synthetic inference probe.
license: PolyForm-Shield-1.0.0
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.2.0"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
---

# KubeTEE Gateway Quickstart

Use the packaged standard-library client to check service health, discover models visible to one client key, and optionally make a small synthetic completion. Health and discovery never imply that inference will succeed.

## Prerequisites

- A client-scoped key supplied by KubeTEE in `KUBETEE_API_KEY`. Never use a master, provider, or administration credential.
- Python 3.10+. Do not install dependencies or paste the key into prompts, files, command arguments, or logs.
- The official base is `https://llm.kubetee.ai/v1`. Do not add another API-version suffix.

## Procedure

Run commands from this skill directory. The client emits one compact JSON object.

1. Check both root health probes and the client-scoped model list without inference:

   ```bash
   python3 scripts/kubetee_gateway.py diagnose
   ```

   Complete this step only after examining every entry in `checks`. A healthy root does not prove model discovery.

2. Enumerate the current scoped IDs:

   ```bash
   python3 scripts/kubetee_gateway.py models
   ```

   Add `--details` to also see each ID's published mode, token window and per-token prices (a second, keyless request to the public catalog). Select an exact entry in `model_ids` yourself. An empty list, guessed alias, remembered alias, or model from another key is not a selection. If `model_ids` is empty or the required scoped ID is missing, request access from the service owner; never choose an arbitrary fallback.

3. Only after the user explicitly approves a billable synthetic probe and supplies the exact model ID:

   ```bash
   python3 scripts/kubetee_gateway.py complete --model EXACT_SCOPED_ID
   ```

   The request is a fixed synthetic prompt that asks for one word, capped at 512 tokens. The model stops when the word is written, so a model that answers directly uses a few tokens. A reasoning model spends tokens on reasoning first: the cap leaves room for that and for the answer. If `cap_reached_before_answer` is `true`, the cap was spent before any answer text; `content_empty: true` then says nothing about the model. Ask the user before repeating with a larger `--max-tokens N` (at most 2048), or use `--max-tokens` with a smaller number to bound the cost further. There are no automatic retries or resubmissions. A timeout or rejected payment does not authorize trying again.

4. If streaming behavior is the specific goal, make that separately approved request:

   ```bash
   python3 scripts/kubetee_gateway.py stream --model EXACT_SCOPED_ID
   ```

   This uses SSE plus `stream_options.include_usage`, with the same cap and a synthetic prompt that asks for a longer answer (the numbers 1 to 100), because a one-word answer cannot show how it was delivered; it costs a few hundred output tokens at most. Reasoning deltas count as streamed output, like answer deltas. The verdict in `stream_classification` rests on when the deltas arrived, counted from the moment the request was sent, not on the number of chunks read: `STREAMING` when at least 8 deltas arrived at 4 or more distinct times with the first and the last at least 0.3 seconds apart; `BUFFERED` when at least 8 deltas arrived within 0.05 seconds of each other after a wait of at least 1 second; `INCONCLUSIVE` otherwise, including an answer too short to tell. `delta_spread_seconds`, `distinct_delta_arrivals`, `first_delta_time` and `last_delta_time` give the measurement.

## Output handling

Generated answer and reasoning text are omitted by default. Add `--show-content` only when the user explicitly wants that text printed. Preserve `requested_model` separately from header-derived `actual_model`; `unknown` means the gateway supplied no applicable routing header. Missing usage token counts are JSON `null`, not zero.

Inspect HTTP status and error category before drawing conclusions. Redacted metadata, call ID, finish reason, usage, SSE event times, and premature EOF status are more useful than resending content.

## Controlled development only

For a deliberately controlled development gateway, use `--base-url URL --allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. URL credentials, queries, fragments, redirects, and duplicate version paths are rejected. Never relax these checks for production.

## Pitfalls

- Authentication and model scope are evaluated per key; do not cache or share discovery across keys.
- A completion is billable work. Neither `models` nor `diagnose` performs one.
- Do not troubleshoot through backend serving, pod, model-management, or gateway-administration routes.
- Treat `premature_eof: true`, malformed events, or an unsuccessful error object as an incomplete probe.

## Verification

A quickstart is complete only when the selected evidence supports the claim: health checks prove only their respective root probes, a 200 model list proves discovery for this key, and a separate completion proves only that explicit request. Report failures without repeating credentials or hidden content.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.

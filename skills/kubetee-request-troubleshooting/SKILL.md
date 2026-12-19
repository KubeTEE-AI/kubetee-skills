---
name: kubetee-request-troubleshooting
description: Diagnose client gateway failures without retries or credential leaks.
license: PolyForm-Shield-1.0.0
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.2.1"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
---

# KubeTEE Request Troubleshooting

Use focused client-side checks to separate health, discovery, request, budget, server, timeout, and streaming failures. The packaged standard-library client sends no automatic retry, hides generated content by default, and cannot invoke administration routes.

## Start without inference

Set `KUBETEE_API_KEY` to the affected client-scoped key, then run from this skill directory:

```bash
python3 scripts/kubetee_gateway.py diagnose
```

Inspect each item in `checks`: root liveness, root readiness, and the scoped `GET` model list. The operation never submits inference. A successful health check does not prove model discovery, and a successful model check remains valid evidence when health fails.

For discovery alone, use `python3 scripts/kubetee_gateway.py models`. Do not choose the first returned ID or an alias to test a missing model.

## Failure classification

Use the JSON `error` object's `category`, HTTP status, and sanitized server `type`, `code`, and `message` together:

| Evidence | Client-side meaning and next inspection |
|---|---|
| 401 `authentication` | Confirm the intended client key is present; do not print or repair it. |
| 403 `permission` | The key may not use this model, or the model is blocked (the message says so). Confirm key scope with the service owner; do not escalate credentials. |
| 400 or 422 `invalid_request` | A model name the gateway does not know answers 400: compare the exact request model with `model_ids`, then the request with the supported schema. |
| 404 `not_found` | The route or the resource ID does not exist. Check the base URL and path; an unknown model name does not answer 404. |
| 429 `cooldown` | Respect the service signal; diagnose before any user-directed later attempt. |
| 429 `budget_exhausted` | Treat body evidence of budget/quota exhaustion separately from cooldown. |
| 5xx `server` | Preserve status and call ID for the service owner; do not retry blindly. |
| `timeout` or `transport` | Report the network phase separately; outcome may be unknown for inference. |
| `redirect_rejected` | Correct the configured client endpoint; credentials are never redirected. |

The client examines error-body type, code, and message to distinguish cooldown from budget exhaustion. It never exposes arbitrary response fields or headers.

## Reproduce an explicit inference issue

Only after the user authorizes a billable synthetic request and gives an exact scoped model ID:

```bash
python3 scripts/kubetee_gateway.py complete --model EXACT_SCOPED_ID
```

The probe asks for one word and is capped at 512 tokens; the model stops when the word is written. For a 200 response with empty content, inspect `cap_reached_before_answer`, `reasoning_present`, `finish_reason`, and usage rather than calling it an empty successful answer. `cap_reached_before_answer: true` means a reasoning model spent the whole cap on reasoning: with the user's approval, repeat once with a larger `--max-tokens N` (at most 2048). Missing token counts are `null`; reported reasoning tokens are never added to or subtracted from `completion_tokens`.

Keep `requested_model` distinct from routing-header-derived `actual_model`. If no routing header is present, actual routing is `unknown`; the response body's model name does not change that fact. `model_api_base` has URL credentials, query, and fragment removed.

## Diagnose streaming separately

With separate explicit approval:

```bash
python3 scripts/kubetee_gateway.py stream --model EXACT_SCOPED_ID
```

Check `done_seen`, `premature_eof`, `malformed_event_count`, usage-only chunks, and event/delta/batch arrival times. The time lists print their first 64 entries (`times_truncated` says when more arrived; the counts are complete) and the whole probe ends with a `timeout` error after 300 seconds. The stream probe asks for a longer synthetic answer (the numbers 1 to 100) under the same cap, because a one-word answer cannot show how it was delivered. The verdict in `stream_classification` rests on when the deltas arrived, counted from the moment the request was sent, not on the number of chunks read: `STREAMING` when at least 8 deltas arrived at 4 or more distinct times with the first and the last at least 0.3 seconds apart; `BUFFERED` when at least 8 deltas arrived within 0.05 seconds of each other after a wait of at least 1 second; `INCONCLUSIVE` otherwise, including an answer too short to tell. `delta_spread_seconds`, `distinct_delta_arrivals`, `first_delta_time` and `last_delta_time` give the measurement. Reasoning deltas are streamed output and count like answer deltas. The client incrementally handles fragmented SSE, reasoning deltas, empty choices, final usage, and the completion marker without resubmission.

Add `--show-content` only when the user explicitly permits generated content and reasoning in output. Avoid sharing even sanitized logs until their scope is understood.

## Configuration and verification

Use the official HTTPS base for production. A controlled development base needs `--base-url` plus `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. Embedded credentials, ambiguous URL parts, and redirects are refused. The TLS context requires at least TLS 1.3 and all reads are bounded.

A diagnosis is complete only when claims match the individual checks and no unapproved inference or retry occurred. Escalation evidence may include statuses, categories, allowed call/routing metadata, and timings—but never keys, authorization values, process arguments, hidden content, backend pod data, or administrative operations.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.

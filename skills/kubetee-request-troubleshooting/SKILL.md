---
name: kubetee-request-troubleshooting
description: Diagnose client gateway failures without retries or credential leaks.
license: MIT
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.1.0"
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
| 403 `permission` | Confirm key scope with the service owner; do not escalate credentials. |
| 400 or 422 `invalid_request` | Compare the exact request model and supported schema. |
| 404 `not_found` | Distinguish an incorrect route from a model unavailable to this key. |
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

The probe uses at most 20 tokens. For a 200 response with empty content, inspect `reasoning_present`, `finish_reason`, and usage rather than calling it an empty successful answer. Missing token counts are `null`; reported reasoning tokens are never added to or subtracted from `completion_tokens`.

Keep `requested_model` distinct from routing-header-derived `actual_model`. If no routing header is present, actual routing is `unknown`; the response body's model name does not change that fact. `model_api_base` has URL credentials, query, and fragment removed.

## Diagnose streaming separately

With separate explicit approval:

```bash
python3 scripts/kubetee_gateway.py stream --model EXACT_SCOPED_ID
```

Check `done_seen`, `premature_eof`, `malformed_event_count`, usage-only chunks, and event/delta/batch arrival times. One arrival burst yields `INCONCLUSIVE`; more than one yields `STREAMING`. The client incrementally handles fragmented SSE, reasoning deltas, empty choices, final usage, and the completion marker without resubmission.

Add `--show-content` only when the user explicitly permits generated content and reasoning in output. Avoid sharing even sanitized logs until their scope is understood.

## Configuration and verification

Use the official HTTPS base for production. A controlled development base needs `--base-url` plus `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. Embedded credentials, ambiguous URL parts, and redirects are refused. The TLS context requires at least TLS 1.3 and all reads are bounded.

A diagnosis is complete only when claims match the individual checks and no unapproved inference or retry occurred. Escalation evidence may include statuses, categories, allowed call/routing metadata, and timings—but never keys, authorization values, process arguments, hidden content, backend pod data, or administrative operations.

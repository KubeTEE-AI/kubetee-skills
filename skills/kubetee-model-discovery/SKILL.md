---
name: kubetee-model-discovery
description: Discover and select currently served models for one client key.
license: PolyForm-Shield-1.0.0
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.2.2"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
---

# KubeTEE Model Discovery

Discover model IDs currently visible to a specific client-scoped key, then make selection an explicit user decision. The standard-library client has no aliases, global cache, credential store, or administration behavior.

## Prerequisites

- Set `KUBETEE_API_KEY` to the client key for the scope being inspected. Do not print it or reuse an administrative key.
- Use Python 3.10+ and the default `https://llm.kubetee.ai/v1` base.

## Procedure

Run from this skill directory:

1. Get the current OpenAI-compatible list:

   ```bash
   python3 scripts/kubetee_gateway.py models
   ```

   The request is exactly `GET /v1/models` against the official gateway. A successful result has `object: list` and validated `data[].id` values; the output is the sanitized IDs in `model_ids`, their count and a call ID. That list carries no other model metadata.

   To choose between models, add the published metadata:

   ```bash
   python3 scripts/kubetee_gateway.py models --details
   ```

   This makes a second `GET`, without the key, to the gateway's public catalog and adds a `models` list with one row per ID of this key: `id`, `listed`, `mode`, `max_input_tokens`, `max_output_tokens`, `input_cost_per_token` and `output_cost_per_token` (US dollars per token), each exactly as the catalog publishes it. `null` means the catalog publishes no value, not zero or unlimited; `listed: false` means the catalog has no entry for that ID. If the catalog request fails, `ok` inside `catalog` is `false` and `model_ids` is still valid. The catalog describes the product; only `model_ids` says what this key can call.

   Without a key, `python3 scripts/kubetee_gateway.py catalog` prints the same fields for every model the public catalog publishes. It sends no key and does not read `KUBETEE_API_KEY`; it is not a statement about what any key can call.

2. Read `model_ids` in the current JSON result. If the list is empty, report that no model was disclosed to this key. If `model_ids` is empty or the required scoped ID is missing, request access from the service owner; never choose an arbitrary fallback. Do not substitute a default, the first model from an earlier result, a public catalog entry, or a guessed alias.

3. Present exact IDs to the user and record which one the user selected. Discovery does not test whether that model can complete a request.

4. If correlation with health is useful, run:

   ```bash
   python3 scripts/kubetee_gateway.py diagnose
   ```

   This performs liveness, readiness, and model discovery, never inference. Inspect checks independently: health 200 is not model entitlement, and failed health must not erase a separately successful scoped list.

5. Only when the user separately authorizes a synthetic billable check of an exact selected ID, run:

   ```bash
   python3 scripts/kubetee_gateway.py complete --model EXACT_SCOPED_ID
   ```

   Do not make this step an automatic part of discovery.

## When the user does not want to pick a model

`kubetee/auto-tee` is auto routing: one model name that picks a model for each prompt. The gateway, which runs in a TEE, classifies the prompt and sends it to one of a small set of KubeTEE models, each running in a TEE. The current set is on <https://kubetee.ai/models>.

- Offer it as one option, only when `model_ids` lists it, and use it only when the user selects it. It is not a default, and not a fallback for a missing ID.
- It has no price of its own, so `--details` prints `null` prices for it. It is not free: each request is charged at the price of the model that answers, which is known only after the answer. Say this before the user approves a billable request.
- The `model` field of the response stays `kubetee/auto-tee`. The response header `x-litellm-complexity-router-tier` names the tier that was chosen, and the page above says which model serves each tier. The packaged helper does not print this header; read it in the client that sends your requests.
- Streaming, tool calls and the request header `X-KubeTEE-Proof: 1` work through it.

## What an ID and its mode tell you

- An ID that ends in `-tee` names a model that runs in a TEE. For any other ID, do not say that it does, and tell the user before they choose it for private content.
- <https://kubetee.ai/models> describes models and says when one is temporarily unavailable; it does not list every ID. The lists this client prints do not show availability.
- `mode`, from `--details` or `catalog`, says which request a model takes. The `complete` and `stream` commands of this skill are chat requests: use them only with `chat`.

| `mode` | Request |
|---|---|
| `chat` | `POST /v1/chat/completions` |
| `embedding` | `POST /v1/embeddings`. Where the page above says so, the `dimensions` parameter asks for shorter vectors. |
| `decisions` | `POST /v1/decisions` or `POST /v1/systemone`, never a chat request: use the `kubetee-decisions` skill. |
| `image_generation` | Use the `kubetee-image-generation` skill. |
| `video_generation` | Use the `kubetee-video-generation` skill. |

## Interpreting results

- `http_status: 200` and `model_ids` establish discovery for the supplied client key at that moment only.
- Authentication, permission, invalid-request, missing-resource, cooldown, budget, server, and timeout categories remain distinct. No failure is retried automatically.
- Repeated calls contact the gateway again; they do not reuse a cross-key or global result.
- `call_id: unknown` means no allowed correlation header arrived. Unknown response fields and disallowed headers are discarded.

## Controlled development only

A custom URL requires both `--base-url` and `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. This does not credential discovery: user information, query strings, fragments, redirects, and duplicated version paths remain invalid. Use custom bases only for an intentionally local test service.

## Pitfalls

- Public model documentation may describe a product without proving that this key can invoke it.
- Model IDs are exact request values. Do not normalize, repair, or generate them.
- Content is hidden unless `--show-content` is explicitly supplied to a separately approved inference command.
- Never use model-management, reload, backend, pod, or administration APIs to make discovery succeed.

## Verification

Discovery is complete when the output is a successful current response and every reported ID came from that response. If selection is requested, verify that the selected value exactly matches one displayed ID and leave any inference as a separate explicit action.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.

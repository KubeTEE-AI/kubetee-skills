---
name: kubetee-video-generation
description: Generate video from text or reference images through the KubeTEE gateway, cost approved first.
license: PolyForm-Shield-1.0.0
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.1.3"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
  - "file_read: caller-selected input files (reference or input images, a JSON request file)"
  - "file_write: caller-selected new output files (one video file, image files in one directory)"
---

# KubeTEE Video Generation

Create a video through `https://llm.kubetee.ai/v1`, using the OpenAI-style videos API: create a job, poll it, download the result. This skill names no model: the client reads the public price list and uses the one public video model listed there, so the model can change without a change to this skill. The packaged standard-library client submits a job only after the user has approved its current cost, and never resubmits.

The bundled client is the same file in the video, image and decision skills, which is why every one of them declares the same file permissions. This skill uses only its `video-*` commands: it reads the reference images you name and writes the one video file you name.

## Prerequisites

- A client-scoped key in `KUBETEE_API_KEY`. Never use a master, provider, or administration credential, and never put the key in prompts, files, command arguments, or logs.
- Python 3.10+. No dependency is installed.
- The key must be allowed to use the video model that step 1 below prints. Check with the `kubetee-model-discovery` skill; if the ID is missing, request access from the service owner.

## Cost comes first

Video is billed per second of output, and a job is charged when it is accepted: a request that the service accepts and later rejects or fails is still charged. Get the request right before submitting it. Durations under 4 seconds are not supported; the client refuses them before any request. Limits beyond the checks named in this file belong to the gateway and to the model behind it; the client carries no other.

1. Read the current model, price and estimate. This sends no key and submits nothing:

   ```bash
   python3 scripts/kubetee_generation.py video-quote --seconds 6
   ```

   The model and the price are read from `https://llm.kubetee.ai/gamma/pricing.json` at that moment, in one request. Never quote a price or a model from memory, from this file, or from an earlier run. `model` is the ID that would be used and `model_source` says why: `catalog` when it is the only public video model in the list, `argument` when it was given with `--model`. If the list has no video model the command fails and names the list; if it has several, the command lists them and stops: ask the user which one and pass it with `--model ID`. The client never picks one.

2. Tell the user the `model`, the duration and `estimated_cost_usd`, and wait for an explicit yes for that model and that amount.

3. If `listed` is false, the list at `https://llm.kubetee.ai/gamma/pricing.json` gives no price for this model, and the client refuses to submit a job for it, whatever flag is passed: tell the user, and use a model that list prices. If `listed` is true and `estimated_cost_usd` is null, the list has prices for the model but no single per-second price (`prices` shows them as returned). Say so and do not guess a figure. Only in that second case may a job be submitted, and only if the user accepts an unknown cost in so many words.

## Procedure

Run commands from this skill directory. Each command prints one compact JSON object.

1. Submit one job, passing the amount the user approved:

   ```bash
   python3 scripts/kubetee_generation.py video-create --seconds 6 \
     --approved-cost-usd APPROVED_USD --approved-model APPROVED_MODEL --aspect-ratio 16:9 \
     --prompt "A drone shot over a foggy pine forest at dawn"
   ```

   `APPROVED_USD` is the `estimated_cost_usd` and `APPROVED_MODEL` the `model` the user said yes to. The client reads the list again, once, before submitting, and refuses to submit when the model it would use is not the approved one or when the approved amount differs from the current estimate: a job is never sent with a model or a price the user was not shown. With `--model ID` (the user's own choice) `--approved-model` is not needed; a model the list names under another kind is refused, and so is a billable request for a model the list gives no price for. `--approve-unpublished-price` replaces the amount only in the case of step 3 where the model is listed but has no single per-second price; it never makes the client submit a job for a model the list does not price. Keep `video_id` from the output.

   | Mode | Flags | Request sent |
   |---|---|---|
   | Text to video | `--aspect-ratio W:H` (required) | `POST /v1/videos`, multipart fields `model`, `prompt`, `seconds`, `aspect_ratio` |
   | Reference images | `--reference a.png [--reference b.jpg ...]` | the same, plus one `input_references` file part per image, in the order given |

   For text to video `--aspect-ratio` is required, for example `16:9` or `1:1`: without it the service accepts and charges the job and then rejects it, so the client refuses to submit. Ask the user which ratio they want; do not pick one silently. Optional: `--size WIDTHxHEIGHT`. Reference files are local PNG, JPEG or WebP images and are uploaded as file parts, never as paths or URLs. Each must be a regular file whose content matches its extension; anything else is refused before the request. Video and audio references are not sent by this client. A reference the service cannot use is answered with 400 and a `param` that names the rejected file part by its position, counted from 0.

   The create answer has `status: queued`, `seconds` as text, and `size` (null when the service did not report one).

2. Poll until the job ends:

   ```bash
   python3 scripts/kubetee_generation.py video-wait --id VIDEO_ID
   ```

   This repeats `GET /v1/videos/{id}`. `status` moves from `queued` to `in_progress` to `completed` or `failed`. Generation can take many minutes. `timed_out: true` means only that polling stopped: the job is still running and already billed, so poll again and never create it a second time. `video-status --id VIDEO_ID` reads the state once.

3. Download a completed video to a new file:

   ```bash
   python3 scripts/kubetee_generation.py video-download --id VIDEO_ID --output clip.mp4
   ```

   This is `GET /v1/videos/{id}/content`. The file must not exist yet. The output reports `bytes`, `sha256` and `looks_like_mp4`. Download soon after completion: results are kept for a limited time, shown as `expires_at` (Unix time) when the service reports it.

## Pitfalls

- `GET /v1/videos` (listing jobs) returns 404. Keep the `video_id`; there is no way to look it up later.
- A 404 on status or download means an unknown or expired ID, not a retry signal.
- An `invalid_request` error on `video-status` or `video-wait` means the status request itself was rejected. First check that the ID is exact and complete: a mistyped or cut-off ID gives the same error. The status request charged nothing, so never create a new job because of it. Each command is a separate run that cannot tell which IDs it created, so through the command line a job the service rejected after accepting it shows as this same `invalid_request` error on the status check, with the service's message. If the ID is exactly the `video_id` that `video-create` printed, read the message as the job's failure and show it to the user: that job was charged when it was accepted.
- A timeout or transport error after `video-create` leaves the outcome unknown: the job may exist and be billed. Report it; do not submit again without a new approval.
- A `failed` job carries a sanitized message in `error`. `rejected_after_acceptance: true` is reported only when the service resolved the ID and returned the job's own error in place of the job; show the message to the user. The job was charged when it was accepted, so correct the request and get a new approval before creating another. Whether a failed job is refunded is decided by the service; check the account's spend instead of assuming.
- Do not use backend, pod, model-management, or gateway-administration routes.

## Controlled development only

A custom URL requires both `--base-url` and `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. URL credentials, queries, fragments and redirects are refused. Never relax these checks for production.

## Verification

The work is complete when the user approved the stated cost before the single create call, the job reached `completed`, and the downloaded file's `bytes` and `sha256` were reported. To audit the confidential-computing evidence of the gateway that served the request, use the `kubetee-attestation-verification` skill; it audits the gateway's public evidence and does not by itself prove what produced a given video.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.

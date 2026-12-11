---
name: kubetee-image-generation
description: Generate or edit images with MiniMax H3 Image through the KubeTEE gateway.
license: MIT
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.1.2"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
  - "file_read: caller-selected input files (reference or input images, a JSON request file)"
  - "file_write: caller-selected new output files (one video file, image files in one directory)"
---

# KubeTEE Image Generation

Generate or edit images with model `minimaxai/minimax-h3-image-tee` through `https://llm.kubetee.ai/v1`, using the OpenAI-style images API. The packaged standard-library client sends one explicitly approved request, decodes the images to files, and never resubmits.

The bundled client is the same file in the video, image and decision skills, which is why every one of them declares the same file permissions. This skill uses only its `price`, `image-generate` and `image-edit` commands: it reads the input images you name and writes new image files in the directory you name.

## Prerequisites

- A client-scoped key in `KUBETEE_API_KEY`. Never use a master, provider, or administration credential, and never put the key in prompts, files, command arguments, or logs.
- Python 3.10+. No dependency is installed.
- The key must be allowed to use the model. Check with the `kubetee-model-discovery` skill; if the ID is missing, request access from the service owner.
- An existing output directory chosen by the user.

## Cost

Images are billed per image. Read the current price before any request; this sends no key:

```bash
python3 scripts/kubetee_generation.py price --kind image
```

The price is read from `https://llm.kubetee.ai/gamma/pricing.json` at that moment. Tell the user `usd_per_image` times the number of images and get an explicit yes. Never quote a price from memory, from this file, or from an earlier run. If `listed` is false or `usd_per_image` is null, say that no single per-image price is published, show `prices` as returned, and do not guess.

## Procedure

Run commands from this skill directory. Each command prints one compact JSON object.

1. Generate, only after the user approved the billable request:

   ```bash
   python3 scripts/kubetee_generation.py image-generate --approve-billable \
     --prompt "A lighthouse at dusk, watercolor" --output-dir OUTPUT_DIR
   ```

   The request is `POST /v1/images/generations` with JSON `model`, `prompt` and `n`. Optional: `--count N` (billed per image) and `--size WIDTHxHEIGHT`.

2. Edit one or more input images:

   ```bash
   python3 scripts/kubetee_generation.py image-edit --approve-billable \
     --prompt "Make the sky stormy" --image INPUT_IMAGE --output-dir OUTPUT_DIR
   ```

   The request is `POST /v1/images/edits` as multipart form data: fields `model`, `prompt`, `n`, and one `image` file part per input. Inputs are local PNG, JPEG or WebP files. Each must be a regular file whose content matches its extension; anything else is refused before the request.

3. Read the result. Each entry in `images` has the `path` written, `format`, `bytes` and `sha256`. Files are named from `--prefix` (default `image` or `edit`), the image's index and the extension of the decoded format, `png` or `jpg`, and are never overwritten. Before sending, the client checks that no name it could write (either extension, for every requested image) exists in the directory, and refuses the request if one does: use an empty directory or a new prefix. At most the requested number of images is written: if the service returns more, the extra ones are not written and `extra_images_skipped` gives their number.

## Large responses

The service returns each image as base64 PNG or JPEG data inside one JSON body (`data[].b64_json`), and a body can be tens of megabytes. The client reads it under a bound (`--max-response-bytes`), decodes it to files, and prints only paths and hashes. Do not print, paste, or load the raw body or the base64 text into the conversation. Use `--timeout` for large images; generation can take minutes.

## Pitfalls

- A timeout or transport error after the request was sent leaves the outcome unknown: the images may have been generated and billed. Report it; do not send the request again without a new approval.
- A response over the bound is rejected after it was billed. Raise the bound deliberately before a large request rather than retrying.
- Only `b64_json` results are accepted. Any other result shape is reported as a response error.
- Do not use backend, pod, model-management, or gateway-administration routes.

## Controlled development only

A custom URL requires both `--base-url` and `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. URL credentials, queries, fragments and redirects are refused. Never relax these checks for production.

## Verification

The work is complete when the user approved the billable request, exactly one request was sent, and every written file was reported with its `bytes` and `sha256`. To audit the confidential-computing evidence of the gateway that served the request, use the `kubetee-attestation-verification` skill; it audits the gateway's public evidence and does not by itself prove what produced a given image.

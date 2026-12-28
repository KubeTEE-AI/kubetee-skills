---
name: kubetee-decisions
description: Ask yes/no, choice and score questions about a text through the KubeTEE gateway.
license: PolyForm-Shield-1.0.0
compatibility: Python 3.10+ with TLS 1.3; KubeTEE OpenAI-compatible client gateway
metadata:
  author: KubeTEE-AI
  version: "0.1.4"
allowed-tools: Read, Glob, Grep
permissions:
  - "environment: KUBETEE_API_KEY and KUBETEE_BASE_URL"
  - "network: public KubeTEE HTTPS; custom destinations require explicit opt-in"
  - "file_read: caller-selected input files (reference or input images, a JSON request file)"
  - "file_write: caller-selected new output files (one video file, image files in one directory)"
---

# KubeTEE Decisions

Ask a decision model structured questions about a text through `https://llm.kubetee.ai/v1`. This skill names no model: the client reads the public price list, so the models can change without a change to this skill. When the list has one public decision model the client uses it; when it has several, the user chooses. It answers with probabilities, not prose: yes/no, one of several choices, or a score on a scale. The packaged standard-library client sends one explicitly approved request and never resubmits.

This client sends text only. Images, audio, video and bounding-box questions are refused; the client rejects them before any request.

The bundled client is the same file in the video, image and decision skills, which is why every one of them declares the same file permissions. This skill uses only its `price` and `decide` commands: it reads the one request file you name and writes no file.

## Prerequisites

- A client-scoped key in `KUBETEE_API_KEY`. Never use a master, provider, or administration credential, and never put the key in prompts, files, command arguments, or logs.
- Python 3.10+. No dependency is installed.
- The key must be allowed to use the decision model that the price step below prints. Check with the `kubetee-model-discovery` skill; if the ID is missing, request access from the service owner.

## Cost

Read the current model and price before any request; this sends no key:

```bash
python3 scripts/kubetee_generation.py price --kind decision
```

The model and the price are read from `https://llm.kubetee.ai/gamma/pricing.json` at that moment, in one request. `model` is the ID that would be used and `model_source` says why: `catalog` when it is the only public model of this kind in the list, `argument` when it was given with `--model`. If the list has no such model the command fails and names the list; if it has several, the command lists them and stops: ask the user which one, then run the price command again with `--model ID` to read that model's price. The client never picks one. A listed model can be temporarily unavailable; the `kubetee-model-discovery` skill names the page that says so. Tell the user the `model`, the price and that the charge grows with the length of the text, then get an explicit yes. Never quote a price or a model from memory, from this file, or from an earlier run. If `listed` is false, the list at `https://llm.kubetee.ai/gamma/pricing.json` gives no price for this model and the client refuses a billable request for it: tell the user, and use a model that list prices. Never guess a price.

## Write the request

Put the request body in a local JSON file. The client sets `model` itself and refuses `stream`: a streamed reply would be charged but could not be read. Two routes take the same questions in two shapes; pick one.

`POST /v1/systemone`: `state` is the text being judged, `questions` is an object keyed by your own names.

```json
{
  "state": "Customer wrote: I was charged twice for order 4411 and want one charge refunded today.",
  "questions": {
    "is_refund_request": {"type": "noul", "instructions": "Is the customer asking for a refund?"},
    "urgency": {"type": "choice", "instructions": "How urgent is this?",
                "criteria": {"low": "can wait a week", "high": "needs action today"}},
    "frustration": {"type": "score", "instructions": "How frustrated is the customer?",
                    "criteria": ["calm", "mildly annoyed", "angry"]}
  }
}
```

`POST /v1/decisions`: `input` is the text, `questions` is a list; answers come back in the same order.

```json
{
  "input": "Customer wrote: I was charged twice for order 4411 and want one charge refunded today.",
  "questions": [
    {"type": "predicate", "name": "is_refund_request", "instructions": "Is the customer asking for a refund?"},
    {"type": "choice", "name": "urgency", "instructions": "How urgent is this?",
     "choices": [{"value": "low", "description": "can wait a week"},
                 {"value": "high", "description": "needs action today"}]},
    {"type": "score", "name": "frustration", "instructions": "How frustrated is the customer?",
     "levels": [{"label": "calm"}, {"label": "mildly annoyed"}, {"label": "angry"}]}
  ]
}
```

Give score levels from lowest to highest. The body may hold only these keys (plus `model`, which the client sets): the client refuses any other key before sending. The routes themselves also accept media fields, which this text-only client refuses, and `/v1/decisions` accepts prompt-cache fields, which the client refuses because it does not account for their effect on a paid request.

## Procedure

Run from this skill directory, only after the user approved the billable request:

```bash
python3 scripts/kubetee_generation.py decide --approve-billable \
  --approved-model APPROVED_MODEL --route systemone --request-file REQUEST_JSON
```

`APPROVED_MODEL` is the `model` the price step printed and the user said yes to. The client reads the list again, once, before sending, and refuses to send when the model it would use is not the approved one: a billable request is never sent with a model the user was not shown. When the price step listed several models, pass the user's choice as `--model ID` in place of `--approved-model` in the `decide` command too: without it the client stops and sends nothing. With `--model ID` `--approved-model` is not needed; a model the list names under another kind is refused, and so is a billable request for a model the list gives no price for. The output repeats `model` and `model_source`. A `model` written in the request file counts as the user's own choice.

Use `--route decisions` for the second shape. The command prints one compact JSON object.

## Reading the answer

| Field | Meaning |
|---|---|
| `answers` | On `systemone`, an object with your question names; on `decisions`, a list in question order. |
| yes/no | `systemone`: `noul` is the probability of yes, and `probabilities` gives `true` and `false`. `decisions`: `probability` is the probability of yes. |
| choice | `choice` is the selected value; `probabilities` gives every option. |
| score | `score` is a number, and it can be a fraction (for example 0.69), not a whole level index. `probabilities` gives every level, which is the direct way to see which level the model favors. The scale of `score` is not confirmed here: report the number as returned and do not convert it to a level or a percentage. |
| `confidence`, `legend` | An answer can carry these. The client passes them through exactly as returned; their meaning and scale are not confirmed here, so quote them as returned and do not build a decision on them. |
| `usage` | `input_tokens` and `output_tokens` as reported; `null` means not reported, not zero. |
| `coverage` | `systemone` only, and only for a model that reports it: `all`, or `partial` (also `partial_coverage: true`) when the text was too long to be covered in full. `null` means that nothing was reported, not that the text was covered. `decisions` always gives `null`. |
| `response_model` | The service's own name for the model. It can differ from the ID you requested; do not compare them. |

Confirmed for this skill: the `answers` shape, `probabilities`, the selected `choice` and `usage`. Everything else inside an answer is passed through as returned. An answer may carry further fields; treat any field not listed here as optional and unexplained.

Report probabilities as probabilities. Do not turn 0.55 into "yes" without saying so. When `partial_coverage` is true, tell the user the answer rests on partial coverage of a very long input and that the request was still billed. Not every model reports coverage. When `coverage` is `null`, tell the user that it is unknown whether a very long text was read in full. Shortening or splitting the text is a new billable request that needs a new approval.

## Pitfalls

- A timeout or transport error after the request was sent leaves the outcome unknown: it may have been answered and billed. Report it; do not send it again without a new approval.
- Answers are model judgments. Do not present them as verified facts about the text.
- The request file can hold sensitive text. Do not copy it into logs or the conversation beyond what the user asked.
- Do not use backend, pod, model-management, or gateway-administration routes.

## Controlled development only

A custom URL requires both `--base-url` and `--allow-custom-base`. Custom HTTP and HTTPS bases are restricted to loopback hosts. URL credentials, queries, fragments and redirects are refused. Never relax these checks for production.

## Verification

The work is complete when the user approved the billable request, exactly one request was sent, and the reported answers, `usage` and `coverage` came from that response. To audit the confidential-computing evidence of the gateway that served the request, use the `kubetee-attestation-verification` skill; it audits the gateway's public evidence and does not by itself prove what produced a given answer.

## License

Required Notice: Copyright (c) 2026 KubeTEE AI LTD (https://kubetee.ai)

This package is licensed under the PolyForm Shield License 1.0.0:
<https://polyformproject.org/licenses/shield/1.0.0>.

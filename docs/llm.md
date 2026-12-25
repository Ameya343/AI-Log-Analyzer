# AI assistant: local models or an API

The assistant is optional and **advisory**. For an incident it writes:

- a summary,
- a likely verdict (true positive, false positive, benign true positive, or needs more data),
- next steps for the analyst.

Analysts can also ask it questions about the evidence. It never changes a score, a verdict, a
suppression or a model. Every answer is shown as a suggestion, and the citations are checked: only
events and alerts that the model was given may be cited, and anything else is removed with a note.

Detection does not depend on the assistant. Leaving it off (`llm.enabled: false`, the default)
loses nothing except the summaries.

## Choosing a provider

| Provider | `llm.provider` | Data leaves your network? | Best for |
|---|---|---|---|
| Ollama on the ALA host or LAN | `ollama` | No | Default; offline labs; privacy-sensitive tenants |
| llama.cpp server, LM Studio, vLLM | `openai` (with `endpoint`) | No, if self-hosted | GPU servers shared by several teams |
| Claude (Anthropic API) | `anthropic` | **Yes**: needs `allow_remote: true` | Best answer quality; long or complex incidents |
| Hosted OpenAI-compatible API | `openai` | **Yes**: needs `allow_remote: true` | When your organisation already has a contract |

ALA refuses a remote provider unless an admin sets `llm.allow_remote: true`. **Ollama "cloud"
models** such as `gpt-oss:120b-cloud` look local but run on ollama.com, so ALA treats them as
remote too. With remote use allowed, users and IPs are pseudonymised by default
(`mask_remote: true`), and secrets are always scrubbed from the evidence.

## Local models: what fits your machine

`ala llm recommend` reads your RAM, GPU and VRAM and the models installed in Ollama. It then ranks
candidates from a catalogue of models with good log-analysis ability. For example, on a laptop
with an RTX 4050 (6 GB VRAM) and 16 GB RAM:

| Rank | Model | Runs as | Approx. speed | Install |
|---|---|---|---|---|
| 1 | Qwen3.5 4B | GPU | ~70 tokens/s | `ollama pull qwen3.5:4b` (~4 GB) |
| 2 | Gemma 4 E4B | GPU | ~70 tokens/s | `ollama pull gemma4:e4b` |
| 3 | Cisco Foundation-Sec-8B-Reasoning (Q8_0) | GPU + CPU | ~9 tokens/s | `ollama pull hf.co/fdtn-ai/Foundation-Sec-8B-Reasoning-Q8_0-GGUF` |

The fast 4B model suits interactive triage. The security-tuned 8B model gives better answers
slowly; it works well for overnight report drafting. Model downloads are several GB, so ALA never
pulls a model by itself.

Measure the candidates on ALA's own task before choosing one:

```bash
ala llm benchmark --model qwen3.5:4b --save    # scores verdicts, ATT&CK technique family and valid JSON; records latency
ala llm recommend                              # saved benchmark scores now feed the ranking
```

Configuration:

```yaml
llm:
  enabled: true
  provider: ollama
  endpoint: http://127.0.0.1:11434
  model: qwen3.5:4b            # omit to use the best installed fit
```

**Small models and endless answers.** A small model sometimes repeats the same list item over and over until it is
cut off, and half an answer is of no use. So ALA sends a limit for every list and every text along with the question,
and an answer always comes to an end. A text that reached its limit ends in "…". If a model still needs more than
4,096 tokens, ALA says so instead of showing half an answer: ask again, or choose a larger model.

**Search queries come from ALA.** Models mix up query languages, and a model that a log line has taken over could
suggest a harmful query. So a summary has none. ALA writes them itself, for Splunk, Elastic, Wazuh and Wireshark:
*Search in your SIEM or Wireshark* on an incident and under each alert, with or without a model. When you ask the model a
question, it is given these queries and told to copy them. If it still writes one itself, for example for a tool that
ALA has none for, a warning above the answer says so.

## Claude (Anthropic API)

The Linux packages and the container image include what it needs. In a copy of the source, install it with
`pip install ".[cloud]"`.

```yaml
llm:
  enabled: true
  provider: anthropic
  allow_remote: true           # required: incident evidence is sent to Anthropic
  mask_remote: true            # default: users and IPs are pseudonymised first
  model: claude-opus-5-5       # the default when omitted
  effort: medium               # low | medium | high | xhigh | max: deeper reasoning costs more and is slower
```

**Credentials.** On your own machine, sign in once with `ant auth login`, a browser sign-in to a
Claude Console account. The Anthropic SDK picks the sign-in up automatically, with no key to copy
or store. On servers and in containers, use an API key instead. Either set `ANTHROPIC_API_KEY`,
or reference a secret from the config, for example `api_key: file:/run/secrets/ala/anthropic-key`.

**How ALA calls Claude.**

- **Structured output:** the request uses `output_config.format` with a JSON schema, so the
  answer always parses into the expected fields.
- **Effort:** `output_config.effort` takes the `llm.effort` value.
- **Refusal fallback:** security incidents contain attack text, which can occasionally trip
  Claude's safety classifiers and produce a refusal. ALA turns on Anthropic's **server-side
  refusal fallback** (`server-side-fallback-2026-07-01` with `fallbacks: "default"`). With it, a
  declined request is retried on a suitable fallback model within the same call.
- **Remaining refusals:** if the request is still refused, the analyst sees "Claude declined the
  request" with the refusal category, and no suggestion. Detection is unaffected.

**Cost.** Each summary sends up to `max_evidence_events` (40) events plus the incident context.
Use `effort: low` or `medium` for routine summaries, and keep `high` or above for questions about
complex incidents.

## Connecting a model from the console

An admin can also connect a model under **Integrations** without touching the config file. It then
replaces the platform's `llm:` setting for that organisation. A remote model needs an extra
confirmation there, and its data is always pseudonymised, whatever `mask_remote` says. If all data
must stay on your network, set `llm.tenants_may_use_remote: false`; it is `true` by default. See
[console.md](console.md).

## Safety design (OWASP LLM01 / LLM02)

Log fields are written by attackers, and no model is immune to instructions hidden in them. ALA cleans the
input, and it also limits what a fooled model can do. Before a model sees log data, ALA:

1. strips control characters and truncates long values;
2. scrubs secrets (passwords in command lines and web addresses, tokens, keys);
3. replaces instruction-like text with a marker, and flags it as a detection (ATT&CK T1698). This covers English
   and 15 other languages, and text that is encoded, spaced out, reversed or padded with invisible characters;
4. pseudonymises users and IPs for remote models, including names typed in a question or note;
5. places evidence between random-boundary fences that the system prompt declares untrusted.

It then validates the answer against the schema, removes links and citations of anything it did not send, and shows
the result as advisory. If the evidence contained injected text, a "benign" verdict becomes
"needs more data".

In the console, the model may suggest *hiding* something (closing, suppressing, switching off a rule) only when
verdicts that people gave already support it. ALA also shows the facts from its own records next to the model's
answer. The full list of rules is in [security.md](security.md#prompt-injection).

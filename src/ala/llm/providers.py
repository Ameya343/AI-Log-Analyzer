"""LLM providers behind one interface: ``generate_json(system, user, schema) -> dict``.

* ``ollama``    local Ollama (``/api/chat`` with a JSON schema in ``format``)
* ``openai``    any OpenAI-compatible server: llama.cpp, LM Studio, vLLM, or a hosted API
* ``anthropic`` Claude through the official Anthropic SDK (structured JSON output, refusal fallback)

Locality policy: a provider is *remote* when data would leave this machine/private network. Remote
providers are refused unless ``llm.allow_remote`` is true. Ollama "cloud" models (``remote_host`` in
``/api/tags``, e.g. ``gpt-oss:120b-cloud``) look local but run on ollama.com, so they count as remote.
"""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from ..security.netguard import is_local_endpoint

log = logging.getLogger("ala.llm")


class LLMError(RuntimeError):
    pass


class LLMPolicyError(LLMError):
    """The configured model would send log data off the network and remote use is not allowed."""


class LLMRefusal(LLMError):
    pass


def _parse_json(text: str) -> dict[str, Any]:
    text = (text or "").strip()
    if text.startswith("```"):
        text = text.strip("`")
        text = text[text.find("{"):]
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise LLMError("model did not return a JSON object")
    try:
        data = json.loads(text[start:end + 1])
    except json.JSONDecodeError as exc:
        raise LLMError(f"model returned invalid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise LLMError("model returned JSON that is not an object")
    return data


def short_text(most: int) -> dict[str, Any]:
    return {"type": "string", "maxLength": most}


def short_list(most: int, of: dict[str, Any]) -> dict[str, Any]:
    return {"type": "array", "maxItems": most, "items": of}


def without_limits(schema: Any) -> Any:
    """The same format for services that refuse limits in it."""
    if isinstance(schema, dict):
        return {k: without_limits(v) for k, v in schema.items() if k not in ("maxItems", "maxLength")}
    return [without_limits(x) for x in schema] if isinstance(schema, list) else schema


def _mark_cut(value: Any, schema: dict[str, Any]) -> Any:
    """A text that reached its limit stops in the middle of a word. "…" shows that, and keeps a cut-off ID or query
    from passing for a whole one."""
    if isinstance(value, dict):
        return {k: _mark_cut(v, schema.get("properties", {}).get(k, {})) for k, v in value.items()}
    if isinstance(value, list):
        return [_mark_cut(v, schema.get("items", {})) for v in value]
    if isinstance(value, str) and len(value) >= schema.get("maxLength", len(value) + 1):
        return value + "…"
    return value


def _parse_answer(content: str, schema: dict[str, Any], cut_off: bool, max_tokens: int) -> dict[str, Any]:
    try:
        return _mark_cut(_parse_json(content), schema)
    except LLMError as exc:
        if cut_off:
            raise LLMError(f"the model did not finish its answer within {max_tokens} tokens. Ask again, or choose a "
                           "larger model") from exc
        raise


class Provider:
    name = "base"
    remote = False

    def __init__(self, model: str, *, timeout: float = 180.0) -> None:
        self.model = model
        self.timeout = timeout

    def generate_json(self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096) -> dict[str, Any]:
        raise NotImplementedError

    def list_models(self) -> list[dict[str, Any]]:
        return []

    def describe(self) -> dict[str, Any]:
        return {"provider": self.name, "model": self.model, "remote": self.remote}


class OllamaProvider(Provider):
    name = "ollama"

    def __init__(self, model: str, endpoint: str = "http://127.0.0.1:11434", *, num_ctx: int = 8192,
                 timeout: float = 180.0, transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(model, timeout=timeout)
        self.endpoint = endpoint.rstrip("/")
        self.num_ctx = num_ctx
        self.client = httpx.Client(timeout=timeout, transport=transport) if transport else httpx.Client(timeout=timeout)
        self.remote = not is_local_endpoint(self.endpoint)

    def list_models(self) -> list[dict[str, Any]]:
        r = self.client.get(f"{self.endpoint}/api/tags")
        r.raise_for_status()
        out = []
        for m in r.json().get("models", []):
            cloud = bool(m.get("remote_host") or m.get("remote_model") or str(m.get("name", "")).endswith("-cloud"))
            out.append({"name": m.get("name"), "local": not cloud and not self.remote,
                        "remote_host": m.get("remote_host"), "size_gb": round((m.get("size") or 0) / 1024 ** 3, 2),
                        "parameter_size": (m.get("details") or {}).get("parameter_size"),
                        "quantization": (m.get("details") or {}).get("quantization_level")})
        return out

    def model_is_remote(self) -> bool:
        if self.remote:
            return True
        try:
            for m in self.list_models():
                if m["name"] == self.model:
                    return not m["local"]
        except httpx.HTTPError:
            pass
        return self.model.endswith("-cloud")

    def generate_json(self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096) -> dict[str, Any]:
        body = {"model": self.model, "stream": False, "format": schema,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                "options": {"temperature": 0, "num_ctx": self.num_ctx, "num_predict": max_tokens}}
        try:
            r = self.client.post(f"{self.endpoint}/api/chat", json=body)
        except httpx.HTTPError as exc:
            raise LLMError(f"Ollama unreachable at {self.endpoint}: {exc}") from exc
        if r.status_code >= 400:
            raise LLMError(f"Ollama error {r.status_code}: {r.text[:200]}")
        answer = r.json()
        return _parse_answer((answer.get("message") or {}).get("content", ""), schema,
                             answer.get("done_reason") == "length", max_tokens)


class OpenAICompatProvider(Provider):
    name = "openai"

    def __init__(self, model: str, endpoint: str, *, api_key: str | None = None, timeout: float = 180.0,
                 transport: httpx.BaseTransport | None = None) -> None:
        super().__init__(model, timeout=timeout)
        self.endpoint = endpoint.rstrip("/")
        if self.endpoint.endswith("/v1"):
            self.endpoint = self.endpoint[:-3]
        headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        kw: dict[str, Any] = {"timeout": timeout, "headers": headers}
        if transport:
            kw["transport"] = transport
        self.client = httpx.Client(**kw)
        self.remote = not is_local_endpoint(self.endpoint)

    def list_models(self) -> list[dict[str, Any]]:
        r = self.client.get(f"{self.endpoint}/v1/models")
        r.raise_for_status()
        return [{"name": m.get("id"), "local": not self.remote} for m in r.json().get("data", [])]

    def generate_json(self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096) -> dict[str, Any]:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        body: dict[str, Any] = {"model": self.model, "messages": messages, "temperature": 0, "max_tokens": max_tokens,
                                "response_format": {"type": "json_schema",
                                                    "json_schema": {"name": "ala_result", "schema": schema,
                                                                    "strict": True}}}
        try:
            r = self.client.post(f"{self.endpoint}/v1/chat/completions", json=body)
            if r.status_code == 400 and without_limits(schema) != schema:  # some servers refuse limits in the format
                schema = body["response_format"]["json_schema"]["schema"] = without_limits(schema)
                r = self.client.post(f"{self.endpoint}/v1/chat/completions", json=body)
            if r.status_code == 400:  # older servers: fall back to plain JSON mode
                schema, body["response_format"] = {}, {"type": "json_object"}
                r = self.client.post(f"{self.endpoint}/v1/chat/completions", json=body)
        except httpx.HTTPError as exc:
            raise LLMError(f"LLM endpoint unreachable: {exc}") from exc
        if r.status_code >= 400:
            raise LLMError(f"LLM endpoint error {r.status_code}: {r.text[:200]}")
        choice = (r.json().get("choices") or [{}])[0]
        return _parse_answer((choice.get("message") or {}).get("content", ""), schema,
                             choice.get("finish_reason") == "length", max_tokens)


class AnthropicProvider(Provider):
    """Claude via the official SDK. Uses structured outputs so the reply is schema-valid JSON."""
    name = "anthropic"
    remote = True
    FALLBACK_MODELS = ("claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-fable-5-2", "claude-fable-5-1")

    def __init__(self, model: str = "claude-opus-5-5", *, api_key: str | None = None, effort: str = "medium",
                 timeout: float = 180.0, base_url: str | None = None, client: Any = None) -> None:
        super().__init__(model or "claude-opus-5-5", timeout=timeout)
        self.effort = effort
        if client is not None:
            self.client = client
        else:
            try:
                import anthropic
            except ImportError as exc:
                raise LLMError("install the 'anthropic' package (pip install 'ai-log-analyzer[cloud]')") from exc
            kw: dict[str, Any] = {"timeout": timeout}
            if api_key:
                kw["api_key"] = api_key  # otherwise the SDK resolves ANTHROPIC_API_KEY or an `ant auth login` profile
            if base_url:
                kw["base_url"] = base_url
            self.client = anthropic.Anthropic(**kw)

    def generate_json(self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 8000) -> dict[str, Any]:
        import anthropic

        kwargs: dict[str, Any] = {
            "model": self.model, "max_tokens": max_tokens, "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {"format": {"type": "json_schema", "schema": without_limits(schema)}, "effort": self.effort},
        }
        if self.model in self.FALLBACK_MODELS:
            # Server-side refusal fallback: if a safety classifier declines (security text can trip the cyber
            # classifier), the API re-runs the request on a fallback model inside the same call.
            kwargs["betas"] = ["server-side-fallback-2026-07-01"]
            kwargs["fallbacks"] = "default"
        try:
            resp = self.client.beta.messages.create(**kwargs)
        except anthropic.AuthenticationError as exc:
            raise LLMError("Claude API authentication failed: run `ant auth login` or set ANTHROPIC_API_KEY") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("Claude API rate limit reached; try again later") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Claude API error {exc.status_code}: {exc.message}") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("cannot reach the Claude API") from exc
        if resp.stop_reason == "refusal":
            cat = getattr(getattr(resp, "stop_details", None), "category", None)
            raise LLMRefusal(f"Claude declined the request (category: {cat})")
        if resp.stop_reason == "max_tokens":
            raise LLMError("Claude's answer was cut off; raise max_tokens")
        text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), "")
        return _parse_json(text)


def build_provider(cfg: Any, resolve_secret=None, *, transport: httpx.BaseTransport | None = None,  # noqa: ANN001
                   model: str | None = None) -> Provider:
    """Build the configured provider and enforce the locality policy."""
    model = model or cfg.model
    api_key = resolve_secret(cfg.api_key) if (cfg.api_key and resolve_secret) else None
    if cfg.provider == "anthropic":
        p: Provider = AnthropicProvider(model or "claude-opus-5-5", api_key=api_key,
                                        effort=getattr(cfg, "effort", "medium"), timeout=cfg.timeout_seconds,
                                        base_url=cfg.endpoint if cfg.endpoint and "anthropic" in cfg.endpoint else None)
    elif cfg.provider == "openai":
        if not model:
            raise LLMError("set llm.model for the OpenAI-compatible endpoint")
        p = OpenAICompatProvider(model, cfg.endpoint, api_key=api_key, timeout=cfg.timeout_seconds,
                                 transport=transport)
    else:
        if not model:
            raise LLMError("no local model selected: run `ala llm recommend` and set llm.model")
        p = OllamaProvider(model, cfg.endpoint, num_ctx=cfg.num_ctx, timeout=cfg.timeout_seconds, transport=transport)
        if p.model_is_remote():
            p.remote = True
    if p.remote and not cfg.allow_remote:
        raise LLMPolicyError(f"{p.name} model {p.model!r} sends data outside this network; an admin must set "
                             "llm.allow_remote: true to use it")
    return p

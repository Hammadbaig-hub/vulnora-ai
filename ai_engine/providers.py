"""AI model providers with structured (JSON-schema) output.

  none               No model. The engine uses its built-in rule-based analyst.
  ollama             Local models via Ollama (free, nothing leaves your machine).
  openai_compatible  Any server speaking the OpenAI chat API: LM Studio,
                     llama.cpp server, vLLM, LocalAI, or a hosted service.

Every provider returns a validated Pydantic object or raises ProviderError.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import TypeVar

import httpx
from pydantic import BaseModel, ValidationError
from urllib.parse import urlsplit

from evidence_collector.redaction import redact_text

logger = logging.getLogger("bughunter.ai")

T = TypeVar("T", bound=BaseModel)

PROVIDERS = ("none", "ollama", "openai_compatible")


class ProviderError(RuntimeError):
    pass


@dataclass
class ProviderConfig:
    provider: str = "none"
    base_url: str = "http://localhost:11434"
    model: str = "llama3.2:3b"
    api_key: str = ""
    timeout: float = 180.0
    temperature: float = 0.1


def _extract_json(text: str) -> str:
    """Models sometimes wrap JSON in ``` fences or add prose; take the outermost object."""
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.S)
    if fence:
        text = fence.group(1).strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ProviderError("model did not return a JSON object")
    return text[start : end + 1]


def _validate(raw: str, schema: type[T]) -> T:
    try:
        return schema.model_validate(json.loads(_extract_json(raw)))
    except (json.JSONDecodeError, ValidationError) as exc:
        raise ProviderError(f"model output failed validation: {str(exc)[:400]}") from exc


class Provider:
    name = "base"

    def __init__(self, config: ProviderConfig, transport: httpx.BaseTransport | None = None) -> None:
        self.config = config
        self.transport = transport

    def _client(self) -> httpx.Client:
        return httpx.Client(transport=self.transport, timeout=self.config.timeout)

    def _chat(self, system: str, user: str, json_schema: dict) -> str:  # pragma: no cover - abstract
        raise NotImplementedError

    def generate(self, system: str, user: str, schema: type[T], retries: int = 1,
                 guide_schema: type[BaseModel] | None = None) -> T:
        """Ask for JSON matching `schema`; on invalid output retry once with the error.

        `guide_schema` (optional) is the stricter schema shown to the model, while
        `schema` is what the reply is parsed with.
        """
        json_schema = (guide_schema or schema).model_json_schema()
        prompt = user
        last_error: ProviderError | None = None
        for _attempt in range(retries + 1):
            raw = self._chat(system, prompt, json_schema)
            try:
                return _validate(raw, schema)
            except ProviderError as exc:
                last_error = exc
                logger.warning("%s returned invalid output: %s", self.name, exc)
                prompt = (
                    f"{user}\n\nYour previous answer was rejected: {exc}\n"
                    "Reply again with ONLY one JSON object that matches the schema."
                )
        raise last_error or ProviderError("no output")

    def list_models(self) -> list[str]:  # pragma: no cover - overridden
        return []


class OllamaProvider(Provider):
    name = "ollama"

    def _chat(self, system: str, user: str, json_schema: dict) -> str:
        url = self.config.base_url.rstrip("/") + "/api/chat"
        payload = {
            "model": self.config.model,
            "stream": False,
            "format": json_schema,  # Ollama structured outputs
            "options": {"temperature": self.config.temperature},
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        try:
            with self._client() as client:
                res = client.post(url, json=payload)
        except httpx.ConnectError as exc:
            raise ProviderError(
                f"cannot reach Ollama at {self.config.base_url}. Is it installed and running? "
                "Start it with: ollama serve"
            ) from exc
        except httpx.TimeoutException as exc:
            raise ProviderError(
                f"Ollama did not answer within {int(self.config.timeout)} s; try a smaller model"
            ) from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"cannot reach Ollama at {self.config.base_url}: {exc.__class__.__name__}") from exc
        if res.status_code == 404:
            raise ProviderError(f"model '{self.config.model}' not found. Run: ollama pull {self.config.model}")
        if res.status_code >= 400:
            raise ProviderError(f"Ollama error {res.status_code}: {res.text[:300]}")
        try:
            return res.json()["message"]["content"]
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("unexpected Ollama response format") from exc

    def list_models(self) -> list[str]:
        try:
            with self._client() as client:
                res = client.get(self.config.base_url.rstrip("/") + "/api/tags", timeout=10)
            res.raise_for_status()
            return sorted(m["name"] for m in res.json().get("models", []))
        except httpx.ConnectError as exc:
            raise ProviderError(
                f"cannot reach Ollama at {self.config.base_url}. Is it installed and running? "
                "Start it with: ollama serve"
            ) from exc
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            raise ProviderError(f"cannot list Ollama models: {exc.__class__.__name__}") from exc


class OpenAICompatibleProvider(Provider):
    """OpenAI-style chat API: LM Studio, llama.cpp, vLLM, LocalAI, Google Gemini, hosted services.

    Google Gemini: base URL https://generativelanguage.googleapis.com/v1beta/openai/
    """

    name = "openai_compatible"
    MAX_OUTPUT_TOKENS = 4096  # caps the cost of each answer on paid APIs

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.config.api_key}"} if self.config.api_key else {}

    def _base(self) -> str:
        """Use the URL as given when it has a path (e.g. Gemini's /v1beta/openai); else add /v1."""
        base = self.config.base_url.rstrip("/")
        path = urlsplit(base).path
        return base if path not in ("", "/") else base + "/v1"

    def _error(self, res: httpx.Response) -> ProviderError:
        body = redact_text(res.text[:400])  # never echo keys back into logs/UI
        lowered = body.lower()
        if res.status_code in (401, 403) or "api_key_invalid" in lowered or "api key not valid" in lowered:
            return ProviderError("the AI server rejected the API key. Check it in AI Settings.")
        if res.status_code == 429:
            return ProviderError("rate limit or quota reached at the AI provider. Wait a minute or check billing.")
        if res.status_code == 404:
            return ProviderError(f"model '{self.config.model}' not found. Use Test connection to see valid names.")
        return ProviderError(f"AI server error {res.status_code}: {body[:300]}")

    def _chat(self, system: str, user: str, json_schema: dict) -> str:
        messages = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        payload = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "max_tokens": self.MAX_OUTPUT_TOKENS,
            "messages": messages,
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": "result", "schema": json_schema},
            },
        }
        url = self._base() + "/chat/completions"
        try:
            with self._client() as client:
                res = client.post(url, json=payload, headers=self._headers())
                if res.status_code == 400 and "api_key" not in res.text.lower():
                    # Server without json_schema support: ask for plain JSON with the schema in the prompt.
                    payload["response_format"] = {"type": "json_object"}
                    messages[0]["content"] = system + "\n\nJSON schema to follow:\n" + json.dumps(json_schema)
                    res = client.post(url, json=payload, headers=self._headers())
        except httpx.ConnectError as exc:
            raise ProviderError(f"cannot reach the AI server at {self.config.base_url}. Is it running?") from exc
        except httpx.TimeoutException as exc:
            raise ProviderError(f"the AI server did not answer within {int(self.config.timeout)} s") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"cannot reach {self.config.base_url}: {exc.__class__.__name__}") from exc
        if res.status_code >= 400:
            raise self._error(res)
        try:
            return res.json()["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise ProviderError("unexpected response format from AI server") from exc

    def list_models(self) -> list[str]:
        try:
            with self._client() as client:
                res = client.get(self._base() + "/models", headers=self._headers(), timeout=15)
        except httpx.ConnectError as exc:
            raise ProviderError(f"cannot reach the AI server at {self.config.base_url}. Is it running?") from exc
        except httpx.HTTPError as exc:
            raise ProviderError(f"cannot list models: {exc.__class__.__name__}") from exc
        if res.status_code >= 400:
            raise self._error(res)
        try:
            # Some servers (e.g. Gemini) prefix ids with "models/"; show the usable name.
            return sorted({str(m["id"]).removeprefix("models/") for m in res.json().get("data", [])})
        except (ValueError, KeyError, TypeError) as exc:
            raise ProviderError("unexpected model list format") from exc


def make_provider(config: ProviderConfig, transport: httpx.BaseTransport | None = None) -> Provider | None:
    """Return a provider, or None for 'none' (rule-based only)."""
    if config.provider == "ollama":
        return OllamaProvider(config, transport)
    if config.provider == "openai_compatible":
        return OpenAICompatibleProvider(config, transport)
    if config.provider == "none":
        return None
    raise ProviderError(f"unknown AI provider '{config.provider}'")

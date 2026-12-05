"""Embedded local chat engine boundary for Elyra.

The GUI talks to this class directly. No Ollama process, cloud API, or remote
service is required. A GGUF model can be loaded through the optional embedded
llama.cpp Python binding when it is present in the Elyra environment.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .adapters import LlamaCppAdapter, LlmAdapter
from .config import LlmConfig


class ChatEngineUnavailable(RuntimeError):
    """Raised when the local language model is not installed yet."""


class LocalChatEngine:
    def __init__(self, model_path: str | Path | None = None, *, adapter: LlmAdapter | None = None) -> None:
        self.config = LlmConfig.load()
        if model_path:
            self.config = LlmConfig(**{**self.config.__dict__, "model_path": Path(model_path)})
        self.model_path = self.config.model_path.expanduser()
        self._adapter = adapter or LlamaCppAdapter()
        self._history: list[dict[str, str]] = []

    @property
    def available(self) -> bool:
        return self.model_path.is_file()

    def _load(self) -> Any:
        if not self.available:
            raise ChatEngineUnavailable(f"Yerel sohbet modeli bulunamadı: {self.model_path}")
        return self._adapter

    def respond(self, message: str, *, security_context: dict[str, Any] | None = None) -> str:
        clean = message.strip()
        if not clean or len(clean) > 2000:
            raise ValueError("message must contain 1-2000 characters")
        adapter = self._load()
        system = (
            "You are Elyra, a local cybersecurity assistant. Explain evidence clearly. "
            "Never claim certainty from one signal, never execute files, and never invent scan results."
        )
        if security_context:
            system += "\nTrusted scanner context (explain only; do not change it): " + str(security_context)[:4000]
        self._history.extend(({"role": "user", "content": clean},))
        try:
            answer = adapter.complete(
                [{"role": "system", "content": system}, *self._history[-12:]], self.config
            )
        except (RuntimeError, FileNotFoundError) as exc:
            raise ChatEngineUnavailable(str(exc)) from exc
        self._history.append({"role": "assistant", "content": answer})
        return answer

    def reset(self) -> None:
        self._history.clear()

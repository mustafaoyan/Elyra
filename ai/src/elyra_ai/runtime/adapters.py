"""Provider-neutral local LLM adapter contract."""

from __future__ import annotations

from typing import Any, Protocol, Sequence

from .config import LlmConfig


class LlmAdapter(Protocol):
    def complete(self, messages: Sequence[dict[str, str]], config: LlmConfig) -> str: ...


class LlamaCppAdapter:
    """GGUF adapter. A future backend only needs to implement LlmAdapter."""

    def __init__(self) -> None:
        self._models: dict[tuple[str, int, int], Any] = {}

    def complete(self, messages: Sequence[dict[str, str]], config: LlmConfig) -> str:
        try:
            from llama_cpp import Llama  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError("Elyra local LLM runtime is not installed") from exc
        if not config.model_path.is_file():
            raise FileNotFoundError(f"Local model not found: {config.model_path}")
        key = (str(config.model_path), config.context_size, config.gpu_layers)
        model = self._models.get(key)
        if model is None:
            model = Llama(
                model_path=str(config.model_path),
                n_ctx=config.context_size,
                n_gpu_layers=config.gpu_layers,
                chat_format=config.chat_format,
                verbose=False,
            )
            self._models[key] = model
        response = model.create_chat_completion(
            list(messages), temperature=config.temperature, max_tokens=config.max_tokens
        )
        return str(response["choices"][0]["message"]["content"]).strip()

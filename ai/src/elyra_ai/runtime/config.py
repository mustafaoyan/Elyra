"""Model-independent local LLM configuration."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class LlmConfig:
    model_id: str = "qwen2.5-1.5b-instruct"
    model_path: Path = Path.home() / ".elyra" / "models" / "chat" / "model.gguf"
    context_size: int = 4096
    temperature: float = 0.2
    max_tokens: int = 512
    gpu_layers: int = -1
    chat_format: str | None = None

    @classmethod
    def load(cls, path: str | Path | None = None) -> "LlmConfig":
        configured_path = path or os.environ.get("ELYRA_LLM_CONFIG")
        config_path = Path(configured_path) if configured_path else Path(__file__).resolve().parents[3] / "config" / "llm.json"
        values: dict[str, object] = {}
        if config_path.is_file():
            values = json.loads(config_path.read_text(encoding="utf-8"))
        model_path = Path(str(values.get("model_path", cls.model_path))).expanduser()
        env_model = os.environ.get("ELYRA_CHAT_MODEL")
        if env_model:
            model_path = Path(env_model)
        return cls(
            model_id=str(values.get("model_id", cls.model_id)),
            model_path=model_path,
            context_size=max(512, int(values.get("context_size", cls.context_size))),
            temperature=float(values.get("temperature", cls.temperature)),
            max_tokens=max(1, int(values.get("max_tokens", cls.max_tokens))),
            gpu_layers=int(values.get("gpu_layers", cls.gpu_layers)),
            chat_format=str(values["chat_format"]) if values.get("chat_format") else None,
        )

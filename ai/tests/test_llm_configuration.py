from pathlib import Path

from elyra_ai.runtime.config import LlmConfig
from elyra_ai.runtime.chat_engine import LocalChatEngine


class FakeAdapter:
    def __init__(self):
        self.config = None

    def complete(self, messages, config):
        self.config = config
        return "local response"


def test_config_loads_model_profile(tmp_path):
    config_file = tmp_path / "llm.json"
    config_file.write_text(
        '{"model_id":"qwen3.5-9b","model_path":"~/model.gguf","context_size":8192,"gpu_layers":20}',
        encoding="utf-8",
    )
    config = LlmConfig.load(config_file)
    assert config.model_id == "qwen3.5-9b"
    assert config.context_size == 8192
    assert config.model_path == Path.home() / "model.gguf"
    assert config.gpu_layers == 20


def test_chat_engine_delegates_to_provider_adapter(tmp_path):
    model = tmp_path / "model.gguf"
    model.write_bytes(b"fixture")
    adapter = FakeAdapter()
    engine = LocalChatEngine(model, adapter=adapter)
    assert engine.respond("Merhaba") == "local response"
    assert adapter.config.model_id == "qwen3.5-9b-instruct-q4_k_m"

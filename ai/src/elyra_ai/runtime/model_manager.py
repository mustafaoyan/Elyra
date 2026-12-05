"""First-run downloader for Elyra's embedded GGUF chat model."""

from __future__ import annotations

import os
import hashlib
import tempfile
import urllib.request
from pathlib import Path

MODEL_FILENAME = "qwen3.5-9b-q4_k_m.gguf"
MODEL_URL = "https://huggingface.co/lmstudio-community/Qwen3.5-9B-GGUF/resolve/main/Qwen3.5-9B-Q4_K_M.gguf?download=true"
MODEL_SHA256 = "cd76ec205963b3b33350093e6904d9de16c4e666fd104e1f632d25c7f15f2a13"


def default_model_path() -> Path:
    configured = os.environ.get("ELYRA_CHAT_MODEL")
    return Path(configured) if configured else Path.home() / ".elyra" / "models" / "chat" / "model.gguf"


def download_model(target: Path | None = None, progress=None) -> Path:
    destination = target or default_model_path()
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkstemp(prefix="elyra-model-", suffix=".part", dir=destination.parent)[1])
    try:
        request = urllib.request.Request(MODEL_URL, headers={"User-Agent": "Elyra-AI/1.0"})
        with urllib.request.urlopen(request, timeout=30) as response, temporary.open("wb") as output:
            total = int(response.headers.get("Content-Length", "0"))
            received = 0
            while chunk := response.read(1024 * 1024):
                output.write(chunk)
                received += len(chunk)
                if progress and total:
                    progress(received / total)
        digest = hashlib.sha256(temporary.read_bytes()).hexdigest()
        if digest.lower() != MODEL_SHA256:
            raise ValueError("downloaded model checksum does not match the pinned Qwen3.5 artifact")
        temporary.replace(destination)
        return destination
    except Exception:
        temporary.unlink(missing_ok=True)
        raise

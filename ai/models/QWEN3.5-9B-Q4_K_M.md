# Qwen3.5-9B Instruct GGUF

## Profile

- Model id: `qwen3.5-9b-instruct-q4_k_m`
- Quantization: `Q4_K_M`
- Runtime: `llama.cpp` through `LlamaCppAdapter`
- Default context: `8192`
- License: Apache 2.0 for the upstream Qwen model and the published quantization metadata
- Source: `lmstudio-community/Qwen3.5-9B-GGUF`
- Artifact: `Qwen3.5-9B-Q4_K_M.gguf`
- SHA-256: `cd76ec205963b3b33350093e6904d9de16c4e666fd104e1f632d25c7f15f2a13`

The 5.63 GB model is not committed to Git. The first-run downloader retrieves
it to the user-local Elyra model directory and verifies this checksum before
activation.

## Safety boundary

The model explains trusted scanner evidence. It does not execute files, make
kernel decisions, delete files, or access the network. Deterministic policy
code remains authoritative for security actions.

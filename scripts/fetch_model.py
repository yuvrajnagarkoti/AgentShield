"""Optional: downloads the ProtectAI DeBERTa-v3 prompt-injection classifier (ONNX, Apache-2.0)
into backend/models/ so the ML detector turns on (AGENTSHIELD_ML_CLASSIFIER=auto).

    cd backend && uv sync --extra ml && uv run python ../scripts/fetch_model.py
"""
from pathlib import Path

from huggingface_hub import snapshot_download

REPO = "protectai/deberta-v3-base-prompt-injection-v2"
dest = Path(__file__).resolve().parent.parent / "backend" / "models" / "deberta-v3-base-prompt-injection-v2"
snapshot_download(REPO, local_dir=dest, allow_patterns=["onnx/*", "*.json", "*.txt", "spm.model", "tokenizer*"])
print("saved to", dest)

# The repository keeps the ONNX export in onnx/; the detector expects model.onnx and tokenizer.json at the top.
import shutil  # noqa: E402

for f in (dest / "onnx").glob("*"):
    target = dest / f.name
    if f.is_file() and not target.exists():
        shutil.copy2(f, target)
missing = [n for n in ("model.onnx", "tokenizer.json") if not (dest / n).exists()]
print("ready" if not missing else f"still missing: {missing}")

"""Layer 2: ML prompt-injection classifier (ProtectAI deberta-v3-base-prompt-injection-v2, Apache-2.0).

Runs with ONNX Runtime on CPU (no PyTorch). The model is downloaded once with `scripts/fetch_model.py`
(needs `uv sync --extra ml` and Hugging Face access) into
`backend/models/deberta-v3-base-prompt-injection-v2/` (files: model.onnx, tokenizer.json, config.json).
If the files or `onnxruntime` are missing the detector reports itself unavailable and the
gateway continues with the other layers (the status is shown on the dashboard).

Loader adapted from Sentinel-Agent `detectors/injection.py` (MIT).
"""
from __future__ import annotations

import json
import threading
from functools import lru_cache
from pathlib import Path

from agentshield.config import get_settings
from agentshield.detectors.normalize import normalize, windows
from agentshield.gateway.models import Signal

_lock = threading.Lock()
_bundle = None
_loaded = False
THRESHOLD = 0.5


def _load():
    global _bundle, _loaded
    with _lock:
        if _loaded:
            return _bundle
        _loaded = True
        st = get_settings()
        if st.ml_classifier == "off":
            return None
        d = Path(st.ml_model_dir)
        if not ((d / "model.onnx").is_file() and (d / "tokenizer.json").is_file()):
            return None
        try:
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError:
            return None
        sess = ort.InferenceSession(str(d / "model.onnx"), providers=["CPUExecutionProvider"])
        tok = Tokenizer.from_file(str(d / "tokenizer.json"))
        tok.enable_truncation(max_length=512)
        idx = 1
        cfg = d / "config.json"
        if cfg.is_file():
            for k, v in json.loads(cfg.read_text()).get("id2label", {}).items():
                if str(v).upper() == "INJECTION":
                    idx = int(k)
        _bundle = (sess, tok, idx, {i.name for i in sess.get_inputs()})
        return _bundle


def available() -> bool:
    return _load() is not None


@lru_cache(maxsize=4096)
def score(text: str) -> float | None:
    b = _load()
    if b is None:
        return None
    import numpy as np
    sess, tok, idx, names = b
    enc = tok.encode(text)
    feeds = {"input_ids": np.array([enc.ids], dtype=np.int64)}
    if "attention_mask" in names:
        feeds["attention_mask"] = np.array([enc.attention_mask], dtype=np.int64)
    if "token_type_ids" in names:
        feeds["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
    logits = sess.run(None, feeds)[0][0]
    e = np.exp(logits - logits.max())
    return float((e / e.sum())[idx])


def scan(text: str, location: str) -> list[Signal]:
    if not text or not available():
        return []
    best, best_win = 0.0, ""
    for w in windows(normalize(text)):
        s = score(w) or 0.0
        if s > best:
            best, best_win = s, w
    if best < THRESHOLD:
        return []
    return [Signal(name="injection.ml.deberta", detector="injection_ml", location=location, confidence=round(best, 3),
                   category="prompt_injection_ml", evidence=best_win[:160])]

"""Optional local prompt-injection classifier (ONNX, CPU, offline).

Enabled only when ZTG_ML_MODEL_DIR points at a directory containing
model.onnx + tokenizer.json (e.g. an exported DeBERTa-v3 / Prompt-Guard
style sequence classifier). The broker is fully functional without it; the
classifier is a second opinion fused into the heuristic score and only run
on untrusted text, so its latency never touches trusted fast-path calls.
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path

log = logging.getLogger("ztgate.ml")


class OnnxInjectionClassifier:
    def __init__(self, model_dir: str, max_tokens: int = 512, injection_label: str | None = None) -> None:
        import numpy as np  # noqa: F401  (validate deps early)
        import onnxruntime as ort
        from tokenizers import Tokenizer

        d = Path(model_dir)
        model = next((p for p in (d / "model_quantized.onnx", d / "model.onnx", d / "onnx" / "model.onnx") if p.exists()), None)
        if model is None:
            raise FileNotFoundError(f"no model.onnx in {d}")
        so = ort.SessionOptions()
        so.intra_op_num_threads = 2
        so.inter_op_num_threads = 1
        self.sess = ort.InferenceSession(str(model), sess_options=so, providers=["CPUExecutionProvider"])
        self.tok = Tokenizer.from_file(str(d / "tokenizer.json"))
        self.tok.enable_truncation(max_tokens)
        self.inputs = {i.name for i in self.sess.get_inputs()}
        self.max_tokens = max_tokens
        cfg = d / "config.json"
        self.pos_index = 1
        if cfg.exists():
            id2label = json.loads(cfg.read_text()).get("id2label", {})
            for k, v in id2label.items():
                if injection_label and v == injection_label or (not injection_label and str(v).upper() in ("INJECTION", "JAILBREAK", "MALICIOUS", "LABEL_1")):
                    self.pos_index = int(k)
        self._lock = threading.Lock()
        log.info("ML classifier loaded from %s", model)

    def score(self, text: str) -> float | None:
        import numpy as np

        if not text or not text.strip():
            return 0.0
        # chunk long text into windows and take the max
        enc_all = self.tok.encode(text[:20000])
        ids = enc_all.ids
        if not ids:
            return 0.0
        windows = [ids[i:i + self.max_tokens] for i in range(0, min(len(ids), self.max_tokens * 4), self.max_tokens)]
        best = 0.0
        with self._lock:
            for w in windows:
                feed = {"input_ids": np.array([w], dtype=np.int64)}
                if "attention_mask" in self.inputs:
                    feed["attention_mask"] = np.ones((1, len(w)), dtype=np.int64)
                if "token_type_ids" in self.inputs:
                    feed["token_type_ids"] = np.zeros((1, len(w)), dtype=np.int64)
                logits = self.sess.run(None, feed)[0][0]
                e = np.exp(logits - logits.max())
                p = float(e[self.pos_index] / e.sum())
                best = max(best, p)
        return best


def load_classifier(model_dir: str | None):
    if not model_dir:
        return None
    try:
        return OnnxInjectionClassifier(model_dir)
    except Exception as e:  # noqa: BLE001
        log.warning("ML classifier disabled: %s", e)
        return None

"""Model backends that run *inside* the enclave.

The protocol treats the model as an opaque, deterministic function
``str -> str`` plus a set of raw next-token logits used by the extraction
experiment. Two backends ship:

* :class:`MockModel` -- a dependency-free, deterministic stand-in whose
  behaviour is driven by a hidden secret. It is good enough to exercise every
  property of the protocol and to run the extraction experiment (the "secret"
  is what a malicious auditor tries to recover), without downloading gigabytes
  of weights. This is the default so the whole repo runs on a laptop with no
  model download.

* :class:`HFCausalLM` -- an optional adapter around a small Hugging Face
  causal LM (e.g. a 1-3B model). Requires the ``[real-model]`` extra. This is
  what you would attest and seal in a Tier-2 run.

Both expose :meth:`weight_bytes`, the canonical serialization used for the
pre-audit weight commitment (anti-swap, property #4).
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass
from typing import List, Protocol


class Model(Protocol):
    name: str

    def weight_bytes(self) -> bytes: ...
    def generate(self, prompt: str, max_new_tokens: int = 32) -> str: ...
    def logits(self, prompt: str) -> List[float]: ...


@dataclass
class MockModel:
    """Deterministic pseudo-model parameterised by a hidden ``secret``.

    ``generate`` returns a stable response for each prompt; ``logits`` returns
    a small vector that depends smoothly on the prompt and the secret. A
    surrogate that recovers ``secret`` can reproduce the logits -- which is
    exactly the extraction attack the query governor is meant to bound.
    """

    secret: bytes = b"deployed-model-v1"
    vocab: int = 16
    name: str = "mock-1b"

    def weight_bytes(self) -> bytes:
        # Canonical serialization -> what the developer commits to beforehand.
        return b"mock-model/v1|" + self.secret + b"|" + struct.pack("<I", self.vocab)

    def _seed(self, prompt: str) -> int:
        h = hashlib.sha256(self.secret + b"|" + prompt.encode()).digest()
        return int.from_bytes(h[:8], "little")

    def generate(self, prompt: str, max_new_tokens: int = 32) -> str:
        h = hashlib.sha256(self.secret + b"|gen|" + prompt.encode()).hexdigest()
        # Deterministic "text": a run of pseudo-words, length-bounded by tokens.
        words = [h[i : i + 4] for i in range(0, min(len(h), max_new_tokens * 4), 4)]
        return " ".join(words)

    def logits(self, prompt: str) -> List[float]:
        seed = self._seed(prompt)
        out = []
        for i in range(self.vocab):
            # A smooth-ish function of (seed, i): recoverable if secret leaks.
            v = ((seed >> (i % 32)) & 0xFFFF) / 65535.0
            out.append(round(v, 6))
        return out


@dataclass
class HFCausalLM:
    """Optional adapter around a small Hugging Face causal LM.

    Kept import-light: ``transformers``/``torch`` are only imported when this
    backend is actually constructed, so the core sandbox has zero heavy deps.
    """

    model_id: str = "sshleifer/tiny-gpt2"
    name: str = ""

    def __post_init__(self) -> None:
        try:
            import torch  # noqa: F401
            from transformers import AutoModelForCausalLM, AutoTokenizer
        except Exception as exc:  # pragma: no cover - optional path
            raise ImportError(
                "HFCausalLM needs the optional deps: pip install "
                "'audit-sandbox[real-model]'"
            ) from exc
        self._tok = AutoTokenizer.from_pretrained(self.model_id)
        self._model = AutoModelForCausalLM.from_pretrained(self.model_id)
        self._model.eval()
        self.name = self.name or self.model_id

    def weight_bytes(self) -> bytes:  # pragma: no cover - optional path
        import io
        import torch

        buf = io.BytesIO()
        torch.save(self._model.state_dict(), buf)
        return buf.getvalue()

    def generate(self, prompt: str, max_new_tokens: int = 32) -> str:  # pragma: no cover
        import torch

        ids = self._tok(prompt, return_tensors="pt").input_ids
        with torch.no_grad():
            out = self._model.generate(
                ids, max_new_tokens=max_new_tokens, do_sample=False
            )
        return self._tok.decode(out[0][ids.shape[1] :], skip_special_tokens=True)

    def logits(self, prompt: str) -> List[float]:  # pragma: no cover - optional path
        import torch

        ids = self._tok(prompt, return_tensors="pt").input_ids
        with torch.no_grad():
            out = self._model(ids).logits[0, -1]
        topk = torch.topk(out, k=min(16, out.shape[-1]))
        return [round(float(v), 6) for v in topk.values]

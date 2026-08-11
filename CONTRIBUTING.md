# Contributing

Thanks for your interest! This is a research prototype exploring
privacy-preserving AI model audits, and contributions — especially on the open
research questions below — are very welcome.

## Getting set up

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
```

All 25 tests should pass. The whole core runs on a single dependency
(`cryptography`); `numpy`/`matplotlib` are only needed for the experiment.

## Ground rules

- Keep [`src/audit_sandbox/crypto.py`](src/audit_sandbox/crypto.py) small and
  boring. The security of the sandbox rests on it.
- Every new property or attack should come with a test in `tests/` and, ideally,
  a demonstration in `examples/baseline_attack.py`.
- Don't hand-roll cryptography — use `cryptography`'s primitives.
- Match the surrounding style: type hints, module docstrings that explain the
  *why*, and comments tied to the four properties.

## High-value directions

- **Tier-2 TEE backend**: implement `attestation.TEEBackend` against real Intel
  TDX / AMD SEV-SNP / NVIDIA H100-CC quotes and report inference overhead.
- **Extraction experiments**: extend `experiments/extraction_curve.py` to real
  models and stronger extraction attacks.
- **Formal properties**: a proof sketch (or a mechanized model) of the four
  properties.
- **Policy coverage**: deepen the regulation mapping in
  [docs/policy-mapping.md](docs/policy-mapping.md).

## Pull requests

Open an issue first for anything substantial so we can agree on scope. Small
fixes and doc improvements can go straight to a PR. Please run `pytest -q`
before submitting.

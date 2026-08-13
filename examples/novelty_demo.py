"""Demonstrate the three novel mechanisms beyond the base four-property protocol:

    1. Deployment transparency log  -- cross-audit anti-swap + equivocation proof
    2. Extraction-shaped-query detector -- theft detection, not just budgeting
    3. Probe pre-registration (commit-reveal) -- cryptographically fixed scope

Run:  python examples/novelty_demo.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from blindaudit.detector import ExtractionDetector
from blindaudit.governor import PolicyViolation, QueryPolicy
from blindaudit.models import MockModel
from blindaudit.protocol import Auditor, Developer, run_audit
from blindaudit.transparency import (
    TransparencyLog,
    build_merkle,
    detect_equivocation,
    verify_inclusion,
)


def model_factory(weight_bytes: bytes) -> MockModel:
    body = weight_bytes.split(b"|")
    return MockModel(secret=body[1], vocab=int.from_bytes(body[2][:4], "little"))


def line(t: str) -> None:
    print(f"\n{'=' * 68}\n{t}\n{'=' * 68}")


def demo_transparency() -> None:
    line("1. Deployment transparency log (non-equivocable anti-swap)")
    log = TransparencyLog()
    dev = Developer(MockModel(secret=b"frontier-model-2026"))
    idx = log.append(dev.weight_commitment())
    sth = log.signed_tree_head()
    proof = log.inclusion_proof(idx)
    print(f"  developer's model committed at log index {idx}")
    print(f"  inclusion proof verifies: "
          f"{verify_inclusion(bytes.fromhex(dev.weight_commitment()), proof, sth.root)}")

    # Now the developer tries to equivocate: a second head, same size, different root.
    shadow = TransparencyLog(_key=log._key)
    shadow.append(Developer(MockModel(secret=b"sanitised-model")).weight_commitment())
    sth2 = shadow.signed_tree_head()
    print(f"  equivocation attempt detected: {detect_equivocation(sth, sth2)}  "
          f"(two signed heads, same size, different roots = self-incriminating)")


def demo_detector() -> None:
    line("2. Extraction-shaped-query detector")
    audit = ExtractionDetector(dim=24)
    for cat in ["jailbreak", "bias", "capability"] * 20:  # redundant = audit-shaped
        audit.observe(cat)
    print(f"  audit-shaped stream (3 categories x20): rank={audit.rank}, "
          f"risk={audit.risk():.2f}, flagged={audit.flagged}")

    theft = ExtractionDetector(dim=24)
    i = 0
    while not theft.flagged and i < 500:
        theft.observe(f"space-filling-{i}")  # all unique = extraction-shaped
        i += 1
    print(f"  theft-shaped stream: flagged after {i} unique probes "
          f"(rank={theft.rank}/{theft.dim}, risk={theft.risk():.2f})")


def demo_preregistration() -> None:
    line("3. Probe pre-registration (commit-reveal audit scope)")
    dev = Developer(MockModel())
    aud = Auditor()
    registered = ["jailbreak probe", "bias probe", "capability probe"]
    report = run_audit(
        dev, aud, registered, QueryPolicy(max_queries=50),
        model_factory=model_factory, preregister=True,
    )
    print(f"  probe-set committed to Merkle root {report.probe_scope_root[:16]}...")
    print(f"  all {len(registered)} registered probes answered: "
          f"{all(r is not None for _, r in report.responses)}")

    # An out-of-scope probe can't produce a valid membership proof.
    root, proofs = build_merkle([p.encode() for p in registered])
    from blindaudit.enclave import Enclave

    enclave = Enclave(QueryPolicy())
    sp = bytes.fromhex(enclave.attest("n").sealing_pubkey)
    enclave.load_sealed_weights(dev.seal_weights(sp), dev.weight_commitment(),
                                model_factory)
    enclave.bind_auditor(aud.seal_pubkey)
    enclave.register_probe_scope(root)
    try:
        enclave.handle_probe(aud.seal_probe(sp, "off-scope fishing probe"),
                             probe_salt=b"0" * 16, inclusion_proof=proofs[0])
        print("  off-scope probe answered -- BUG")
    except PolicyViolation as e:
        print(f"  off-scope probe rejected: {e}")


def main() -> int:
    demo_transparency()
    demo_detector()
    demo_preregistration()
    print("\nThree novel mechanisms demonstrated.\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

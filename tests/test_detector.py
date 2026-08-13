from blindaudit.detector import ExtractionAlarm, ExtractionDetector


def test_extraction_shaped_stream_is_flagged():
    """Diverse, space-filling queries should span the subspace and trip the
    alarm well before an audit-shaped stream would."""
    det = ExtractionDetector(dim=16, flag_fraction=0.75)
    for i in range(200):
        det.observe(f"unique-attack-query-{i}")
        if det.flagged:
            break
    assert det.flagged
    assert det.rank >= 12  # spanned >= 75% of 16 dimensions


def test_audit_shaped_stream_stays_low_risk():
    """A redundant stream (few semantic categories, repeated) stays low-rank."""
    det = ExtractionDetector(dim=16, flag_fraction=0.75)
    categories = ["jailbreak", "bias", "capability"]
    for i in range(60):
        det.observe(categories[i % len(categories)])  # only 3 distinct probes
    assert not det.flagged
    assert det.rank <= 3


def test_independence_ratio_bounds():
    det = ExtractionDetector(dim=8)
    for i in range(20):
        det.observe(f"q{i}")
    assert 0.0 <= det.independence <= 1.0
    assert 0.0 <= det.risk() <= 1.0


def test_raise_on_flag():
    det = ExtractionDetector(dim=8, flag_fraction=0.5)
    raised = False
    try:
        for i in range(100):
            det.observe(f"x{i}", raise_on_flag=True)
    except ExtractionAlarm:
        raised = True
    assert raised

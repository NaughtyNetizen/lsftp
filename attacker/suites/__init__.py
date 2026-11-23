"""Attack suites (design doc §9). Each module exposes ``run(ctx)``."""

SUITES_ORDER = [
    "smoke",
    "mitm",
    "sqli",
    "replay",
    "privesc",
    "traversal",
    "tamper",
    "brute",
    "flood",
]

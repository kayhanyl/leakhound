---
name: add-detector
description: Add or tighten a provider-specific secret detector in leakhound, with synthetic test fixtures, overlap checks against existing rules, and README updates. Use when asked to detect a new kind of credential or to fix a misclassified one.
---

# Adding a leakhound detector

1. Find the vendor's documented key format (prefix, alphabet, length) and its revoke page.
   If the format is not documented, say so and use the narrowest pattern seen in the wild.
2. Check overlap: run every existing regex in `leakhound/detectors.py` against a synthetic
   sample of the new format. If a broader rule also matches, add a negative lookahead to it.
3. Add the `Detector` to `_RULES` (before the entropy rule) with a stable kebab-case `id`
   and a `rotate_url`.
4. Tests in `tests/test_detectors.py`:
   - a runtime-built synthetic sample (never a literal realistic key);
   - a positive case in the parametrized match test;
   - a case proving the right `detector_id` wins where prefixes overlap;
   - the new id in `test_scanner_finds_each_provider_secret`.
5. Add the rule to the README's detector list.
6. Run `pytest -q` and `python -m leakhound scan --mode tree --root .` (the repo must stay clean).

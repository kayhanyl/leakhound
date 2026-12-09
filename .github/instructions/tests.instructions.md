---
applyTo: "tests/**/*.py"
---

# Test conventions

- Fake secrets are **synthetic and built at runtime** from repeated nonsense, e.g.
  `"ghp_" + ("aB3dE5" * 6)[:36]`. Never paste a realistic-looking key as one literal:
  GitHub push protection and leakhound's own self-scan would flag it.
- Every detector needs a positive case in `test_detector_matches_its_secret` and, when a
  prefix overlaps another rule, a test that the right `detector_id` wins.
- Add a negative case for placeholders or near-miss shapes when you tighten a regex.
- Tests must not touch the network. Git tests use a temporary repository.

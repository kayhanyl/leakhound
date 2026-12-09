---
applyTo: "leakhound/detectors.py"
---

# Detector rules

- Each `Detector` needs `id` (kebab-case, stable: users reference it in
  `disable_detectors`), `description`, `severity`, `regex`, `secret_group`, `provider`
  and a `rotate_url` that points at the page where the credential is revoked.
- Anchor regexes with `\b` and a fixed vendor prefix. Avoid patterns that also match
  another provider's prefix; if two rules overlap, make the broader one exclude the
  narrower prefix with a negative lookahead.
- Provider rules stay before `GenericEntropyDetector`, which must remain last.
- Update the README's detector table when you add or rename a rule.

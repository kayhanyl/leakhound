# leakhound: notes for Copilot

leakhound is a Python (3.9+) secret scanner for CI diffs and git history. It ships as a
CLI (`leakhound scan --mode tree|diff|working|history`) and as a composite GitHub Action
(`action.yml`). Read `THREAT_MODEL.md` before changing behaviour.

## Principles that must not be broken

- **Never print a raw secret.** Findings leave the tool only as masked previews
  (see `leakhound/report.py`). Logs, PR comments, issues and test output included.
- **Rotation first.** Remediation text tells people to rotate at the provider; history
  rewriting is optional cleanup. leakhound never rotates, rewrites history or force-pushes.
- **Precision over recall.** A noisy rule gets disabled by users. Prefer a provider-specific
  regex with a fixed prefix and length over a broad one, and drop placeholders
  (`looks_like_placeholder`).

## Layout

- `leakhound/detectors.py`: provider rules (`_RULES`) and the generic entropy rule (last).
- `leakhound/scanner.py`: runs every enabled detector over text and builds findings.
- `leakhound/gitutil.py`: diff and history extraction. `leakhound/ghreport.py`: PR comments and issues.
- `leakhound/config.py`: `.leakhound.yml` loading (exclude paths, allow lists, disabled detectors).
- `tests/`: pytest. CI runs `pytest -q` on Python 3.9 and 3.12.

## Working on it

- Set up with `pip install -e ".[dev]"`, run `pytest -q`. Keep 3.9 compatible syntax
  (no `match`, no `X | Y` in runtime annotations).
- No new runtime dependencies beyond PyYAML without a strong reason.
- leakhound scans this repository in CI (`.github/workflows/scan.yml`). Never commit a
  token-shaped literal outside `tests/`; inside tests, build fake secrets at runtime (see below).

## MCP

`.mcp.json` configures GitHub's read-only MCP server for local clients (Copilot CLI and
editors). Copilot cloud agent and code review do not read it: their MCP servers are set in
the repository's Settings → Copilot, and they already have a read-only GitHub server by default.

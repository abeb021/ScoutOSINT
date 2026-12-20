## Summary

<!-- What problem does this change solve, and why is this approach appropriate for Scout? -->

## Changes

<!-- Bullet the main code, test, and documentation changes. -->

-

## Related issues

<!-- Link issues with "Closes #..." or explain if there is no issue. -->

## Validation

<!-- Paste the commands you ran and their results. Use a temporary SCOUT_DATA_DIR and never include secrets. -->

- [ ] `uv run pytest`
- [ ] `uv run ruff check .`
- [ ] `uv run ruff format --check .`
- [ ] `uv run mypy src tests`
- [ ] JavaScript syntax checks (`node --check` for static JS) if static assets changed
- [ ] `python scripts/check_release.py` or `scripts/check.sh --release` if packaging, dependencies, or release files changed

## Checklist

- [ ] Tests are hermetic: no live network/provider/API-key calls in default pytest.
- [ ] New tools are passive-by-default, schema-validated, bounded, and declare appropriate class/noise/rate-limit metadata.
- [ ] No secrets, tokens, private case data, or personal data are included in code, tests, fixtures, logs, or screenshots.
- [ ] Product-facing static UI does not expose forbidden demo/fixture/synthetic labels (covered by `tests/test_ui_static.py`).
- [ ] Security/privacy impact considered (untrusted MCP code, prompt injection in evidence, SSRF, secret handling, approvals).
- [ ] Docs/changelog updated where behavior, configuration, or benchmark tasks changed (without editing generated or unrelated files).
- [ ] I agree my contribution is licensed under the repository's MIT License and follows `CODE_OF_CONDUCT.md`.

# Releasing ScoutOSINT

This document describes local release preparation, versioning, artifact
verification, tagging, and container steps. It intentionally does **not** publish
anything; pushing tags, creating GitHub releases, publishing to PyPI/package
registries, and pushing container images require maintainer credentials and are
manual actions outside agent/CI automation.

## Versioning

- Use [Semantic Versioning](https://semver.org/). The project is pre-1.0
  (`0.x.y`): minor bumps may include breaking changes, patch bumps are fixes.
- Keep the package version synchronized in:
  - `pyproject.toml` (`[project] version`);
  - `src/scout/__init__.py` (`__version__`);
  - `src/scout/api/app.py` (`FastAPI(version=...)` and `/api/health` version, if
    changed for a release);
  - `CHANGELOG.md` (`## [Unreleased]` moved to `## [x.y.z] - YYYY-MM-DD`).
- Benchmark suite versions (`osint_playbooks_starter` / `osint_live_web` report
  `version: "0.2.0"`) are independent of the package version. Bump them only
  when benchmark task/result schema semantics change, and document the change in
  [BENCHMARK.md](BENCHMARK.md).
- Do not bump the version unless the change is intended for a release; feature
  branches should leave versioning to the release commit.

## Pre-release checks

From a clean checkout of the release commit:

```bash
uv sync --frozen
scripts/check.sh
scripts/check.sh --release
```

`scripts/check.sh` runs hermetic `pytest`, Ruff lint/format, strict mypy, and
`node --check` for static JS when Node is installed; `--release` additionally
builds and verifies distributions. The release commit should also have green CI
(lint/type/pytest/static/JS/container jobs).

## Build and verify distributions

```bash
uv build --out-dir dist
uv run python scripts/check_release.py --dist-dir dist
```

`uv build` produces a wheel and source distribution (`scout_osint-<version>`).
`scripts/check_release.py` verifies:

- the project version matches `scout.__version__`;
- both a `.whl` and `.tar.gz` are present for that version;
- the wheel includes the Python package, static UI assets, built-in playbook
  JSONs, knowledge skills JSON, benchmark modules, license, and console entry
  point;
- the sdist includes `pyproject.toml`, `README.md`, `LICENSE`, and the `src/scout`
  package;
- wheel static assets do not contain forbidden product-facing demo/fixture/
  synthetic strings;
- the wheel can be imported/extracted in isolation and exposes the package
  version.

Compute checksums for the release notes/artifacts (do not commit `dist/`):

```bash
sha256sum dist/scout_osint-*.whl dist/scout_osint-*.tar.gz
```

Optional clean-environment wheel smoke test:

```bash
uv venv /tmp/scout-release-venv
uv pip install --python /tmp/scout-release-venv/bin/python dist/scout_osint-*.whl
/tmp/scout-release-venv/bin/python -c "import scout; print(scout.__version__)"
/tmp/scout-release-venv/bin/scout --help
```

The manual GitHub Actions workflow **Release artifact check**
(`.github/workflows/release-check.yml`, `workflow_dispatch`) runs `uv build` and
the verification script on a runner without publishing; use it for a
reproducible artifact check.

## Container steps

The `Dockerfile` builds from `python:3.12-slim`, installs the package, creates a
non-root `scout` user (UID 10001), uses `/data` for state, and runs
`scout serve --host 0.0.0.0 --port 8765` inside the container. The Compose example
publishes only `127.0.0.1:8765`.

```bash
docker compose config -q
docker build --tag scout-osint:<version> .
docker run --rm --name scout-release-smoke -p 127.0.0.1:18765:8765 scout-osint:<version>
# In another terminal:
curl -fsS http://127.0.0.1:18765/api/health
docker stop scout-release-smoke
```

To persist container state, use a volume writable by UID 10001 (for a bind
mount, ensure ownership, e.g. `docker run -v scout-data:/data ...` or adjust
host directory permissions). Do not bake API keys, tokens, or case data into
images; pass provider keys via runtime environment/secret injection only. CI
runs `docker compose config -q`, `docker build`, and a `/api/health` smoke test.

## Tagging and release notes (maintainer)

1. Update `CHANGELOG.md`, bump versions if needed, run checks, and commit
   (`Release vX.Y.Z`).
2. Build artifacts and record checksums (above).
3. Create an annotated tag: `git tag -a vX.Y.Z -m "ScoutOSINT vX.Y.Z"`.
4. Push the commit and tag (`git push origin main`, `git push origin vX.Y.Z`) —
   only when authorized; agents/contributors must not push or tag release
   commits.
5. Draft a GitHub Release from the tag using the changelog section, attach the
   wheel/sdist (and checksums), and note the supported Python version (`>=3.12`),
   benchmark caveat (synthetic vs real-world), and security reporting link.
6. Optional maintainer-only publishing (not automated here): publish the
   verified wheel/sdist to your chosen package index using the index's token/
   trusted-publishing setup, and push a version-tagged container image to your
   registry after scanning it. Never commit or print registry/PyPI credentials in
   CI logs or repository files.

If a release is broken, prefer yanking the package release (where supported),
marking the GitHub release as pre-release/deprecated, and publishing a patch
release with the fix; avoid rewriting published tags.

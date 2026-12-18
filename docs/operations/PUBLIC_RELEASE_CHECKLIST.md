# Public Release Checklist (`phonebook-sec`)

Use this checklist before pushing `main` / `v*` tags to the public GitHub mirror or publishing to PyPI.

## 1. Pre-Publish Verification
- [ ] Confirm all `pandadevops/phonebook` GitLab CI jobs are green on `main`.
- [ ] Run value-free + distribution checks locally:
  ```bash
  uv run --with pytest pytest -q tests/test_distribution_apache.py tools/rotator/tests/test_repo_value_free.py
  ```
- [ ] Confirm zero private hostnames or internal domains appear on public surfaces:
  ```bash
  grep -rn -E "pandaops\.dev|d8vee|192\.168\.0\.|100\.109\.|dreamfyre|artemis" \
    pyproject.toml README.md docs/USER_MANUAL.md docs/MANIFEST_SCHEMA.md \
    SECURITY.md CONTRIBUTING.md NOTICE skills/ examples/
  ```
- [ ] Build clean wheel + sdist and verify `LICENSE` / `NOTICE` bundling:
  ```bash
  rm -f dist/*
  uv build --out-dir dist/
  ```
- [ ] Clean-room wheel install smoke test:
  ```bash
  python3 -m venv /tmp/pb-smoke && /tmp/pb-smoke/bin/pip install dist/*.whl
  /tmp/pb-smoke/bin/phonebook --help
  /tmp/pb-smoke/bin/secret-rotate --help
  ```

## 2. GitHub Mirror & PyPI Trusted Publisher
- [ ] Ensure GitHub repository `pandadevops/phonebook` exists and has `pypi` environment configured for OIDC Trusted Publishing (`pypa/gh-action-pypi-publish`).
- [ ] Push `main` and the annotated release tag (`vX.Y.Z`) to the `github` remote:
  ```bash
  git push github main --tags
  ```
- [ ] Confirm `.github/workflows/ci.yml` (Ubuntu 3.11–3.14, Alpine, macOS, WSL2) and `.github/workflows/release.yml` pass.

## 3. Post-Publish Smoke Check
- [ ] Verify public installation from PyPI:
  ```bash
  uv tool install phonebook-sec
  ```
- [ ] Verify agent skill installation:
  ```bash
  npx skills add pandadevops/phonebook --dry-run
  ```

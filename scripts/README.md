# Scripts

This directory contains the repository guard scripts used by contributors and CI. All scripts are safe to run locally: they read files and process metadata, and they do not execute code from the working tree.

## `check-malware.py`

Static scanner for supply-chain and PR malware payloads (for example hidden whitespace payloads, obfuscated JS/config droppers, suspicious package hooks, and tampered font/binary signatures).

- **Inputs**
  - `--self-test`: run built-in positive/negative detection self-tests and exit
  - `--root <path>`: repository root to scan (default: current directory)
- **Exit codes**
  - `0`: scan completed with no suspicious payloads (or self-test passed)
  - `1`: suspicious payloads/findings were detected
  - `2`: usage/argument error
- **Run locally**

```bash
# Scan the repository from the repo root
python3 scripts/check-malware.py

# Run the scanner's built-in self-test
python3 scripts/check-malware.py --self-test
```

## `contributor-guard.py`

Checks PR metadata and diff text for common contribution-policy violations (title format, linked issue, unchecked checklist items, forbidden files, maintainer-only paths, lockfile-only dependency bumps, and risky Rust patterns).

- **Inputs**
  - `--base <git-ref>`: base ref used for the local diff (default: `origin/main`; falls back to `main`)
  - `--self-test`: runs built-in unit tests for the guard logic and exits
  - Environment (used by CI): `PR_TITLE`, `PR_BODY`, `PR_AUTHOR_ASSOCIATION`, `PR_AUTHOR_LOGIN`, `GITHUB_ACTIONS`
- **Exit codes**
  - `0`: no blocking problems (warnings may still be printed)
  - `1`: one or more blocking problems, or a git/input error while collecting the diff
  - `2`: usage/argument error
- **Run locally**

```bash
# Run the guard's self-tests
python3 scripts/contributor-guard.py --self-test

# Check your branch against main (also run cargo fmt --check via make guard)
make guard

# Run only the metadata/diff checks against a specific base
python3 scripts/contributor-guard.py --base origin/main
```

## `flag-build-changes.py`

Advisory reviewer aid that flags risky lines added in build/dependency/CI files (Cargo manifests/build scripts, lockfile source changes, npm lifecycle hooks, workflow/script edits, toolchain config). It never executes PR code.

- **Inputs**
  - `--base <git-ref>`: base ref for the diff (default: `GITHUB_BASE_REF` or `origin/main`)
  - `--head <git-ref>`: head ref for the diff (default: `HEAD`)
  - `--fail-on-findings`: exit non-zero when findings are present (off by default; advisory mode)
  - `--self-test`: runs built-in unit tests and exits
- **Exit codes**
  - `0`: no findings, or findings reported in advisory mode (default)
  - `1`: findings were reported and `--fail-on-findings` was set, or the git diff could not be read
  - `2`: usage/argument error
- **Run locally**

```bash
# Show advisory findings for your branch
python3 scripts/flag-build-changes.py --base origin/main

# Run the built-in self-test
python3 scripts/flag-build-changes.py --self-test

# Use strict mode (useful when you want a local gate)
python3 scripts/flag-build-changes.py --base origin/main --fail-on-findings
```

## `workflow-edit-gate.py`

CI gate that blocks pull requests from untrusted authors that modify `.github/` (workflows, CODEOWNERS, templates, dependabot config). It reads changed file names and author identity via the GitHub API; it does not check out or run PR code.

- **Inputs**
  - `--self-test`: runs built-in unit tests and exits
  - Environment (required in CI): `GH_TOKEN`, `REPO` (`owner/name`), `PR_NUMBER`, `PR_AUTHOR`
  - Optional: GitHub API access through the `gh` CLI
- **Exit codes**
  - `0`: no protected `.github/` changes, or the author is an allowed maintainer/bot
  - `1`: an untrusted author modified a protected `.github/` path, or an API/CLI call failed
  - `2`: usage/argument error
- **Run locally**

```bash
# Run the built-in self-test (no GitHub token required)
python3 scripts/workflow-edit-gate.py --self-test
```

The live gate is intended for CI (`pull_request_target`); local runs normally use only `--self-test`.

## Other scripts

- `check-doc-extensions.sh`: validates that docs outside `specs/` use `.mdx`.
- `deploy_testnet.sh`: builds, deploys, and smoke-tests `contracts/verifier-sample` on Stellar testnet. Run `scripts/deploy_testnet.sh --help` for usage.

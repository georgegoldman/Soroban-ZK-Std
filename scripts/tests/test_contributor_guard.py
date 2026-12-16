"""Regression tests for scripts/contributor-guard.py.

Git calls are mocked with fixtures so the tests run without a real repository.
"""

import importlib.util
import subprocess
from pathlib import Path

import pytest

GUARD_PATH = Path(__file__).resolve().parents[1] / "contributor-guard.py"


@pytest.fixture(scope="session")
def guard():
    spec = importlib.util.spec_from_file_location("contributor_guard", GUARD_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class FakeGit:
    """Minimal git stand-in driven by fixture data."""

    def __init__(self):
        self.refs = {}
        self.files_diff = ""
        self.added_diff = ""
        self.log_output = ""
        self.calls = []

    def __call__(self, *args):
        self.calls.append(args)
        if args[:3] == ("rev-parse", "--verify", "--quiet"):
            ref = args[3]
            if ref.endswith("^{commit}"):
                ref = ref[: -len("^{commit}")]
            if ref in self.refs:
                return self.refs[ref] + "\n"
            raise subprocess.CalledProcessError(1, ["git", *args])
        if args[0] == "diff" and "--name-status" in args:
            return self.files_diff
        if args[0] == "diff" and "-U0" in args:
            return self.added_diff
        if args[0] == "log":
            return self.log_output
        return ""


@pytest.fixture
def fake_git(monkeypatch, guard):
    fake = FakeGit()
    monkeypatch.setattr(guard, "git", fake)
    return fake


@pytest.fixture
def clean_pr_env(monkeypatch):
    monkeypatch.setenv("PR_TITLE", "test(guard): add regression tests")
    monkeypatch.setenv("PR_BODY", "Fixes #123\n- [x] tests pass")
    monkeypatch.setenv("PR_AUTHOR_ASSOCIATION", "NONE")
    monkeypatch.setenv("PR_AUTHOR_LOGIN", "contributor")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)


# ---------------------------------------------------------------------------
# Dependabot exemption
# ---------------------------------------------------------------------------

def test_dependabot_exempt_from_issue_link(guard):
    rep = guard.Report()
    guard.check_body(rep=rep, body="Bumps foo from 1.0.0 to 2.0.0", author="dependabot[bot]")
    assert rep.fails == []


def test_human_still_needs_issue_link(guard):
    rep = guard.Report()
    guard.check_body(rep=rep, body="Bumps foo from 1.0.0 to 2.0.0", author="contributor")
    assert any("link an issue" in msg for msg in rep.fails)


def test_lookalike_login_not_exempt(guard):
    rep = guard.Report()
    guard.check_body(rep=rep, body="Bumps foo", author="dependabot")
    assert any("link an issue" in msg for msg in rep.fails)


def test_dependabot_still_fails_unchecked_box(guard):
    rep = guard.Report()
    guard.check_body(rep=rep, body="Bumps foo\n- [ ] tests pass", author="dependabot[bot]")
    assert any("unchecked" in msg for msg in rep.fails)


def test_run_waives_issue_link_for_dependabot(guard, fake_git, clean_pr_env, monkeypatch):
    monkeypatch.setenv("PR_TITLE", "build(deps): bump foo from 1.0.0 to 2.0.0")
    monkeypatch.setenv("PR_BODY", "Bumps foo from 1.0.0 to 2.0.0")
    monkeypatch.setenv("PR_AUTHOR_LOGIN", "dependabot[bot]")
    fake_git.refs["origin/main"] = "base-sha"
    fake_git.files_diff = "M\tfrontend/package.json\n"

    assert guard.run("origin/main") == 0


def test_run_human_without_issue_link_fails(guard, fake_git, clean_pr_env, capsys, monkeypatch):
    monkeypatch.setenv("PR_BODY", "Bumps foo from 1.0.0 to 2.0.0")
    fake_git.refs["origin/main"] = "base-sha"
    fake_git.files_diff = "M\tfrontend/package.json\n"

    assert guard.run("origin/main") == 1
    assert "link an issue" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Stale-base handling
# ---------------------------------------------------------------------------

def test_resolve_base_prefers_valid_requested_ref(guard, fake_git):
    fake_git.refs["origin/main"] = "abc123"
    fake_git.refs["HEAD^1"] = "def456"

    assert guard.resolve_base("origin/main") == "abc123"
    assert fake_git.calls[0] == ("rev-parse", "--verify", "--quiet", "origin/main^{commit}")


def test_resolve_base_falls_back_to_merge_parent_for_stale_sha(guard, fake_git):
    fake_git.refs["HEAD^1"] = "merge-parent"
    fake_git.refs["origin/main"] = "origin-tip"

    assert guard.resolve_base("deadbeef" * 5) == "merge-parent"
    refs_tried = [call[3].removesuffix("^{commit}") for call in fake_git.calls]
    assert refs_tried[:2] == ["deadbeef" * 5, "HEAD^1"]


def test_resolve_base_falls_back_to_origin_main(guard, fake_git):
    fake_git.refs["origin/main"] = "origin-tip"

    assert guard.resolve_base("stale-sha") == "origin-tip"
    refs_tried = [call[3].removesuffix("^{commit}") for call in fake_git.calls]
    assert refs_tried == ["stale-sha", "HEAD^1", "origin/main"]


def test_resolve_base_fails_when_no_candidate_resolves(guard, fake_git):
    with pytest.raises(guard.GitError, match="could not resolve base ref"):
        guard.resolve_base("missing-sha")


def test_run_diffs_against_resolved_stale_base(guard, fake_git, clean_pr_env):
    fake_git.refs["HEAD^1"] = "resolved-base"
    fake_git.files_diff = "M\tREADME.md\n"

    assert guard.run("stale-sha") == 0

    diff_calls = [call for call in fake_git.calls if call[0] == "diff"]
    assert any("resolved-base...HEAD" in call for call in diff_calls)
    assert not any("stale-sha...HEAD" in arg for call in diff_calls for arg in call)


def test_run_reports_unresolvable_base(guard, fake_git, clean_pr_env, capsys):
    assert guard.run("missing-sha") == 1
    assert "could not resolve base ref" in capsys.readouterr().out


def test_changed_files_parses_git_status_output(guard, fake_git):
    fake_git.files_diff = (
        "M\tcrates/soroban-zk-core/src/lib.rs\n"
        "A\tscripts/tests/test_contributor_guard.py\n"
        "D\thackathon-demo/x.rs\n"
    )

    changes = guard.changed_files("base-sha")

    assert changes == [
        ("M", "crates/soroban-zk-core/src/lib.rs"),
        ("A", "scripts/tests/test_contributor_guard.py"),
        ("D", "hackathon-demo/x.rs"),
    ]
    assert fake_git.calls == [
        ("diff", "--name-status", "--no-renames", "base-sha...HEAD")
    ]

"""Exercise the version hook against real Git staging and commit state."""

import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
HOOK = ROOT / "scripts/precommit-dev-version.py"
VERSION_FILES = ("pyproject.toml", "src/openhop_core/__init__.py", "tests/test_basic.py")


def fixture_git_env():
    # Hooks can inherit an absolute temporary index (commit -a / path commits).
    # Changing cwd is not enough: foreign repositories must clear Git's local env.
    local_names = subprocess.check_output(
        ["git", "rev-parse", "--local-env-vars"], text=True
    ).splitlines()
    env = {name: value for name, value in os.environ.items() if name not in local_names}
    env.update(
        GIT_AUTHOR_NAME="Test", GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test", GIT_COMMITTER_EMAIL="test@example.com",
    )
    return env


def git(repo, *args):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", *args],
        cwd=repo, check=True, capture_output=True, text=True,
        env=fixture_git_env(),
    )


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-b", "dev")
    for name in VERSION_FILES:
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        contents = {
            "pyproject.toml": '[project]\nversion = "1.1.4.dev10"\n',
            "src/openhop_core/__init__.py": '__version__ = "1.1.4.dev10"\n',
            "tests/test_basic.py": 'def test_version():\n    assert __version__ == "1.1.4.dev10"\n',
        }
        target.write_text(contents[name])
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "baseline")
    (tmp_path / "change.txt").write_text("change\n")
    git(tmp_path, "add", "change.txt")
    return tmp_path


def run_hook(repo):
    return subprocess.run(
        [sys.executable, str(HOOK)], cwd=repo, capture_output=True, text=True, env=fixture_git_env()
    )


def test_bumps_all_three_and_waits_for_review_without_staging(repo):
    result = run_hook(repo)
    assert result.returncode == 1
    for name in VERSION_FILES:
        assert '"1.1.4.dev11"' in (repo / name).read_text()
        assert '"1.1.4.dev10"' in git(repo, "show", ":" + name).stdout
    assert "git add" in result.stdout


def test_retry_does_not_bump_again_and_next_commit_does(repo):
    assert run_hook(repo).returncode == 1
    git(repo, "add", ".")
    assert run_hook(repo).returncode == 0
    git(repo, "commit", "-m", "first change")
    (repo / "change.txt").write_text("another change\n")
    git(repo, "add", "change.txt")
    assert run_hook(repo).returncode == 1
    for name in VERSION_FILES:
        assert '"1.1.4.dev12"' in (repo / name).read_text()


def test_preserves_a_manual_version_bump(repo):
    for name in VERSION_FILES:
        path = repo / name
        path.write_text(path.read_text().replace("1.1.4.dev10", "1.1.4.dev15"))
    git(repo, "add", ".")
    assert run_hook(repo).returncode == 0
    assert '"1.1.4.dev15"' in (repo / "pyproject.toml").read_text()


@pytest.mark.parametrize("branch", ["main", "fix/example"])
def test_other_branches_are_unchanged(repo, branch):
    git(repo, "switch", "-c", branch)
    assert run_hook(repo).returncode == 0
    assert git(repo, "diff", "--name-only").stdout == ""


def test_check_without_staged_changes_does_not_bump(repo):
    git(repo, "reset", "--", "change.txt")
    assert run_hook(repo).returncode == 0
    assert git(repo, "diff", "--name-only").stdout == ""


def test_mismatched_versions_fail_without_modifying_files(repo):
    path = repo / "tests/test_basic.py"
    path.write_text(path.read_text().replace("1.1.4.dev10", "1.1.4.dev8"))
    before = {name: (repo / name).read_text() for name in VERSION_FILES}
    result = run_hook(repo)
    assert result.returncode == 1
    assert "disagree" in result.stdout
    assert {name: (repo / name).read_text() for name in VERSION_FILES} == before

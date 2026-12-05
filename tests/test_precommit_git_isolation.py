"""Commit through the installed pytest hook without corrupting its parent index."""

import os
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize("commit_args", [("-a",), ("--", "change.py")], ids=["all", "path"])
def test_installed_pytest_hook_preserves_invoking_commit_index(tmp_path, commit_args):
    # This harness must itself be isolated when run from the real repository's hook.
    local_names = subprocess.check_output(
        ["git", "rev-parse", "--local-env-vars"], text=True
    ).splitlines()
    env = {name: value for name, value in os.environ.items() if name not in local_names}
    env.update(
        GIT_AUTHOR_NAME="Test",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test",
        GIT_COMMITTER_EMAIL="test@example.com",
        VIRTUAL_ENV=sys.prefix,
        PRE_COMMIT_HOME=str(tmp_path / "hook-cache"),
    )
    repo = tmp_path / "outer"
    repo.mkdir()

    def run(*args):
        return subprocess.run(args, cwd=repo, env=env, capture_output=True, text=True, timeout=60)

    def git(*args):
        result = run("git", "-c", "commit.gpgsign=false", *args)
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout

    git("init", "-b", "fix/index-isolation")
    for name in (
        "pyproject.toml",
        "src/openhop_core/__init__.py",
        "scripts/precommit-dev-version.py",
        "scripts/precommit-pytest.sh",
        "tests/test_precommit_dev_version.py",
    ):
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / name).read_bytes())
    (repo / "scripts/precommit-pytest.sh").chmod(0o755)
    (repo / "change.py").write_text("value = 1\n")
    (repo / "other.py").write_text("other = 1\n")
    (repo / ".pre-commit-config.yaml").write_text(
        "repos:\n  - repo: local\n    hooks:\n      - id: pytest\n        name: pytest\n"
        "        entry: ./scripts/precommit-pytest.sh\n        language: system\n"
        "        pass_filenames: false\n        always_run: true\n"
    )
    git("add", ".")
    git("commit", "-m", "baseline")
    installed = run(sys.executable, "-m", "pre_commit", "install")
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert (repo / ".git/hooks/pre-commit").is_file()

    (repo / "change.py").write_text("value = 2\n")
    (repo / "other.py").write_text("other = 2\n")
    result = run("git", "-c", "commit.gpgsign=false", "commit", "-m", "through hook", *commit_args)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "pytest" in result.stderr + result.stdout
    assert git("show", "HEAD:change.py") == "value = 2\n"
    assert (
        git("show", "HEAD:src/openhop_core/__init__.py")
        == (ROOT / "src/openhop_core/__init__.py").read_text()
    )
    expected_other = "other = 2\n" if commit_args == ("-a",) else "other = 1\n"
    assert git("show", "HEAD:other.py") == expected_other
    expected_changes = {"change.py", "other.py"} if commit_args == ("-a",) else {"change.py"}
    assert (
        set(git("diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD").splitlines())
        == expected_changes
    )
    git("write-tree")  # All index objects must resolve in the outer repository.

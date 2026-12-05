"""Bump the three checked-in dev versions once per commit on the dev branch."""

import re
import subprocess
from pathlib import Path

VERSION_FIELDS = {
    "pyproject.toml": r'^version\s*=\s*"([^"]+)"\s*$',
    "src/openhop_core/__init__.py": r'^__version__\s*=\s*"([^"]+)"\s*$',
    "tests/test_basic.py": r'^    assert __version__ == "([^"]+)"\s*$',
}


def main():
    branch = subprocess.run(
        ["git", "symbolic-ref", "--quiet", "--short", "HEAD"], capture_output=True, text=True
    )
    if branch.stdout.strip() != "dev":
        return 0
    staged = subprocess.run(["git", "diff", "--cached", "--quiet"])
    if staged.returncode == 0:
        return 0
    if staged.returncode != 1:
        staged.check_returncode()

    # Read and validate everything before writing any of the version files.
    fields = []
    for name, pattern in VERSION_FIELDS.items():
        text = Path(name).read_text()
        matches = list(re.finditer(pattern, text, re.MULTILINE))
        if len(matches) != 1:
            print(f"Expected one version field in {name}; no versions changed.")
            return 1
        fields.append((name, text, matches[0]))
    current = fields[0][2].group(1)
    if any(match.group(1) != current for _, _, match in fields):
        print("The three version files disagree; align them before committing to dev.")
        return 1
    previous = subprocess.check_output(["git", "show", "HEAD:pyproject.toml"], text=True)
    previous_match = re.search(VERSION_FIELDS["pyproject.toml"], previous, re.MULTILINE)
    if previous_match is None:
        print("Cannot read the committed version; no versions changed.")
        return 1
    if current != previous_match.group(1):
        # A manual bump or the first hook attempt already prepared this commit.
        return 0
    dev = re.fullmatch(r"(\d+\.\d+\.\d+\.dev)(\d+)", current)
    if dev is None:
        print("Set a .devN version in all three files before committing to dev.")
        return 1
    version = dev.group(1) + str(int(dev.group(2)) + 1)
    for name, text, match in fields:
        Path(name).write_text(text[: match.start(1)] + version + text[match.end(1) :])
    print(f"Bumped dev version to {version}. Review, stage the three files, and retry:")
    print("git add " + " ".join(VERSION_FIELDS))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Every package a container build or start fetches is pinned and hash-checked.

Fork hardening, fix 6. A version range or a moving branch lets whoever
controls the registry (or the upstream account) change what ends up in an
image without a commit here. Hash-locked files live in containers/requirements/
(regenerate with scripts/lock-container-requirements.sh) and npm package-lock
files; npm ci checks each tarball's integrity.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILES = sorted((ROOT / "containers").glob("*.Dockerfile"))
LOCKS = sorted((ROOT / "containers" / "requirements").glob("*.txt"))


def _instructions(path: Path) -> list[str]:
    """Dockerfile instructions with continuation lines joined, comments dropped."""
    text = "\n".join(
        line for line in path.read_text().splitlines() if not line.lstrip().startswith("#")
    )
    return [" ".join(chunk.split()) for chunk in text.replace("\\\n", " ").splitlines()]


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: p.name)
def test_pip_installs_require_hashes(dockerfile: Path) -> None:
    for line in _instructions(dockerfile):
        for cmd in re.findall(r"pip3? install[^&;]*", line):
            if "--upgrade pip" in cmd or "ensurepip" in cmd:
                continue
            assert "--require-hashes" in cmd and " -r " in cmd, f"{dockerfile.name}: {cmd}"


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: p.name)
def test_npm_uses_lockfiles(dockerfile: Path) -> None:
    for line in _instructions(dockerfile):
        assert not re.search(r"\bnpm (install|i)\b(?! -g npm)", line), f"{dockerfile.name}: {line}"
        assert "npm pack" not in line, f"{dockerfile.name}: {line}"


@pytest.mark.parametrize("dockerfile", DOCKERFILES, ids=lambda p: p.name)
def test_no_branch_clones(dockerfile: Path) -> None:
    for line in _instructions(dockerfile):
        assert "git clone" not in line, f"{dockerfile.name}: clone a pinned commit instead: {line}"


def test_ghidra_downloads_are_hash_checked() -> None:
    for dockerfile in DOCKERFILES:
        text = dockerfile.read_text()
        if "ghidra.zip" not in text:
            continue
        sha = re.search(r"ARG GHIDRA_SHA256=([0-9a-f]*)", text)
        assert sha and len(sha.group(1)) == 64, dockerfile.name
        assert 'if [ -n "$GHIDRA_SHA256" ]' not in text, f"{dockerfile.name}: optional check"


@pytest.mark.parametrize("lock", LOCKS, ids=lambda p: p.name)
def test_lock_files_pin_every_package_with_hashes(lock: Path) -> None:
    requirements = re.findall(r"^([A-Za-z0-9_.\-\[\]]+)(\S*) \\$", lock.read_text(), re.M)
    assert requirements, lock.name
    for name, spec in requirements:
        assert spec.startswith("=="), f"{lock.name}: {name}{spec}"
    blocks = re.split(r"\n(?=[A-Za-z])", lock.read_text())
    for block in blocks:
        if block.strip() and not block.startswith("#"):
            assert "--hash=sha256:" in block, f"{lock.name}: {block.splitlines()[0]}"


@pytest.mark.parametrize(
    "lock", ["packages/decepticon/decepticon_sandbox/web/templates", "containers/rea"]
)
def test_npm_lockfiles_carry_integrity(lock: str) -> None:
    import json

    lockfile = ROOT / lock / "package-lock.json"
    # On disk is not enough: an ignored lockfile never reaches the build.
    tracked = subprocess.run(
        ["git", "ls-files", "--error-unmatch", str(lockfile)], cwd=ROOT, capture_output=True
    )
    assert tracked.returncode == 0, f"{lockfile} is not committed"
    packages = json.loads(lockfile.read_text())["packages"]
    for key, meta in packages.items():
        if key:
            assert meta.get("integrity", "").startswith("sha512-"), f"{lock}: {key}"
            assert meta["resolved"].startswith("https://registry.npmjs.org/"), f"{lock}: {key}"


def test_compose_runtime_installs_are_hash_pinned() -> None:
    compose = (ROOT / "docker-compose.yml").read_text()
    for cmd in re.findall(r"(?:uv )?pip install[^\n]*", compose):
        assert "--require-hashes" in cmd, cmd

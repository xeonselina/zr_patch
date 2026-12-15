import subprocess
import sys

import pytest

from tools import gate
from tools.check_repository import ROOT, check_content, check_path, check_repository


@pytest.mark.parametrize("name", [
    "test.BiN", "test.BI", "data.RAW12", "private/a.md", "captures/t.json",
    "data.pcapng", "sample.bin.py", "trace.zip", "local_data/a.json",
    "donors/file.json", "recovered/sample.md", "other/.gitkeep", "patch.fxpatch",
])
def test_disallowed_path(name):
    with pytest.raises(ValueError):
        check_path(name)


@pytest.mark.parametrize("data", [b"x\0y", b"\xff", b"A" * 512, b"-----BEGIN " + b"PRIVATE KEY-----"])
def test_disallowed_content(data):
    with pytest.raises(ValueError):
        check_content("source.py", data)


def test_oss_marker_must_be_empty():
    name = "reference/nikon-oss/.gitkeep"
    check_path(name)
    check_content(name, b"")
    with pytest.raises(ValueError, match="empty"):
        check_content(name, b"unexpected")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    for key in ("GIT_DIR", "GIT_INDEX_FILE", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
        monkeypatch.delenv(key, raising=False)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    return tmp_path


def test_force_added_ignored_asset(repo):
    (repo / "mock.BIN").write_text("synthetic")
    check_repository(repo)
    subprocess.run(["git", "add", "-f", "mock.BIN"], cwd=repo, check=True)
    with pytest.raises(ValueError, match="private path"):
        check_repository(repo)


def test_index_leak_hidden_by_worktree(repo):
    path = repo / "example.md"
    path.write_bytes(b"\x00")
    subprocess.run(["git", "add", "example.md"], cwd=repo, check=True)
    path.write_text("clean")
    with pytest.raises(ValueError, match="binary"):
        check_repository(repo)


def test_untracked_symlink(repo):
    (repo / "file.md").symlink_to(".gitignore")
    with pytest.raises(ValueError, match="non-regular"):
        check_repository(repo)


def test_gate_stops_on_failure(monkeypatch):
    calls = []

    def fail(command, **kwargs):
        calls.append(command)
        raise subprocess.CalledProcessError(2, command)

    monkeypatch.setattr(sys, "argv", ["gate.py", "--qemu"])
    monkeypatch.setattr(subprocess, "run", fail)
    assert gate.main() != 0
    assert calls == [gate.BASELINE[0][1]]

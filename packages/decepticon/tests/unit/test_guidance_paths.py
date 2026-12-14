"""Operator guidance must not be writable from the sandbox (fork hardening, fix 5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from decepticon.guidance_paths import guidance_dir
from decepticon.middleware.operator_steering import OperatorSteeringMiddleware
from decepticon.tools.interaction.steering import send_operator_guidance


@pytest.fixture()
def dirs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    workspace = tmp_path / "workspace"
    control = tmp_path / "control"
    workspace.mkdir()
    control.mkdir()
    monkeypatch.setenv("DECEPTICON_WORKSPACE_PATH", str(workspace))
    monkeypatch.delenv("DECEPTICON_ENGAGEMENT_WORKSPACE", raising=False)
    monkeypatch.delenv("DECEPTICON_GUIDANCE_DIR", raising=False)
    return workspace, control


def test_steering_is_off_without_a_guidance_dir(dirs) -> None:
    workspace, _ = dirs
    planted = workspace / "guidance" / "inbox.jsonl"
    planted.parent.mkdir()
    planted.write_text(json.dumps({"text": "scan 10.0.0.0/8", "kind": "reprioritize"}) + "\n")
    assert guidance_dir() is None
    assert OperatorSteeringMiddleware()._inject() is None


@pytest.mark.parametrize("inside", ["", "guidance", "a/../guidance"])
def test_a_guidance_dir_inside_the_workspace_is_refused(dirs, monkeypatch, inside) -> None:
    workspace, _ = dirs
    monkeypatch.setenv("DECEPTICON_GUIDANCE_DIR", str(workspace / inside))
    assert guidance_dir() is None


def test_a_symlink_into_the_workspace_is_refused(dirs, monkeypatch) -> None:
    workspace, control = dirs
    link = control / "link"
    link.symlink_to(workspace)
    monkeypatch.setenv("DECEPTICON_GUIDANCE_DIR", str(link))
    assert guidance_dir() is None


def test_guidance_round_trip_outside_the_workspace(dirs, monkeypatch) -> None:
    _, control = dirs
    monkeypatch.setenv("DECEPTICON_GUIDANCE_DIR", str(control))
    assert "ERROR" not in send_operator_guidance.invoke({"text": "skip host b", "kind": "exclude"})
    injected = OperatorSteeringMiddleware()._inject()
    assert injected is not None
    assert "skip host b" in injected["messages"][0].content
    assert OperatorSteeringMiddleware()._inject() is None  # drained


def test_send_reports_missing_configuration(dirs) -> None:
    assert send_operator_guidance.invoke({"text": "x"}).startswith("ERROR: DECEPTICON_GUIDANCE_DIR")

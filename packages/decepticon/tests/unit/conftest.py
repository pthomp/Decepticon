"""Shared unit-test setup.

Agent tools that touch control-plane files are confined to the engagement
workspace (``decepticon.tools._confine``). Unit tests exercise those tools on
pytest's temporary files, so allow pytest's base temp directory as an extra
root here. This is test-only: production has no knob that widens the roots.
Tests of the confinement itself opt out with ``@pytest.mark.real_workspace_roots``.
"""

from __future__ import annotations

import pytest


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "real_workspace_roots: do not add pytest's temp dir to the tool workspace roots",
    )


@pytest.fixture(autouse=True)
def _tool_paths_may_use_pytest_tmp(
    request: pytest.FixtureRequest,
    tmp_path_factory: pytest.TempPathFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    if request.node.get_closest_marker("real_workspace_roots"):
        return
    from decepticon.tools import _confine

    real_roots = _confine.workspace_roots
    base = tmp_path_factory.getbasetemp().resolve()

    def roots_with_pytest_tmp() -> tuple:
        return (*real_roots(), base)

    monkeypatch.setattr(_confine, "workspace_roots", roots_with_pytest_tmp)

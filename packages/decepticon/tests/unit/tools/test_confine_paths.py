"""Agent tools that touch files in the control plane stay inside the workspace.

These tools run in the LangGraph process, which also holds the operator's
provider keys (environment) and OAuth token files. A model-chosen path, possibly
steered by prompt injection from target content, must not read or write
outside the engagement workspace, including through symlinks planted in the
shared ``/workspace`` by the sandbox.
"""

from __future__ import annotations

import ast
import asyncio
import inspect
import json
from pathlib import Path

import pytest

from decepticon.tools._confine import (
    WorkspacePathError,
    confine_paths,
    confine_to_workspace,
)

PACKAGE = Path(__file__).resolve().parents[3] / "decepticon"

# These tests check the real roots; do not add pytest's temp dir (see conftest).
pytestmark = pytest.mark.real_workspace_roots


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    ws = tmp_path / "workspace"
    ws.mkdir()
    monkeypatch.setenv("DECEPTICON_WORKSPACE_PATH", str(ws))
    monkeypatch.delenv("DECEPTICON_ENGAGEMENT_WORKSPACE", raising=False)
    return ws


# ── helper ─────────────────────────────────────────────────────────────────


def test_paths_inside_the_workspace_are_allowed(workspace: Path) -> None:
    (workspace / "scan.xml").write_text("<x/>")
    assert confine_to_workspace(str(workspace / "scan.xml")) == str(
        (workspace / "scan.xml").resolve()
    )
    assert confine_to_workspace("scan.xml") == str((workspace / "scan.xml").resolve())
    assert confine_to_workspace(str(workspace / "new" / "out.json")).endswith("new/out.json")


@pytest.mark.parametrize(
    "escape",
    ["/proc/self/environ", "/root/.claude/.credentials.json", "/etc/passwd", "../outside.txt", "/"],
)
def test_paths_outside_the_workspace_are_rejected(workspace: Path, escape: str) -> None:
    with pytest.raises(WorkspacePathError, match="engagement workspace"):
        confine_to_workspace(escape)


def test_dotdot_inside_an_absolute_path_is_rejected(workspace: Path) -> None:
    with pytest.raises(WorkspacePathError):
        confine_to_workspace(str(workspace / "sub" / ".." / ".." / "secret"))


def test_symlink_planted_in_the_workspace_is_rejected(workspace: Path, tmp_path: Path) -> None:
    secret = tmp_path / "credentials.json"
    secret.write_text('{"token": "operator-secret"}')
    (workspace / "innocent.bin").symlink_to(secret)
    (workspace / "dir-link").symlink_to(tmp_path)
    with pytest.raises(WorkspacePathError):
        confine_to_workspace(str(workspace / "innocent.bin"))
    with pytest.raises(WorkspacePathError):
        confine_to_workspace(str(workspace / "dir-link" / "credentials.json"))


def test_engagement_workspace_env_is_an_extra_root(
    workspace: Path, tmp_path: Path, monkeypatch
) -> None:
    host_ws = tmp_path / "host-ws"
    host_ws.mkdir()
    monkeypatch.setenv("DECEPTICON_ENGAGEMENT_WORKSPACE", str(host_ws))
    assert confine_to_workspace(str(host_ws / "a.txt")).startswith(str(host_ws.resolve()))


def test_invalid_values_are_rejected(workspace: Path) -> None:
    for bad in ("", "   ", "a\x00b"):
        with pytest.raises(WorkspacePathError):
            confine_to_workspace(bad)


# ── decorator ──────────────────────────────────────────────────────────────


def test_decorator_returns_an_error_and_never_runs_the_body(workspace: Path) -> None:
    calls: list[str] = []

    @confine_paths("path")
    def read(path: str) -> str:
        calls.append(path)
        return "read"

    result = json.loads(read("/proc/self/environ"))
    assert "engagement workspace" in result["error"]
    assert result["rejected"] == {"path": "/proc/self/environ"}
    assert calls == []
    assert read(str(workspace / "ok.txt")) == "read"
    assert read("") == "read"  # empty means "use the default"


def test_decorator_supports_async_tools(workspace: Path) -> None:
    @confine_paths("path")
    async def read(path: str) -> str:
        return f"read {path}"

    assert inspect.iscoroutinefunction(read)
    assert "error" in json.loads(asyncio.run(read("/etc/shadow")))
    assert asyncio.run(read("x.txt")).startswith("read ")


def test_decorator_keeps_the_tool_schema() -> None:
    def original(path: str, min_length: int = 5) -> str:
        return path

    wrapped = confine_paths("path")(original)
    assert inspect.signature(wrapped) == inspect.signature(original)


def test_decorator_rejects_unknown_parameter_names() -> None:
    with pytest.raises(TypeError, match="no parameter"):

        @confine_paths("pth")
        def read(path: str) -> str:
            return path


# ── real tools ─────────────────────────────────────────────────────────────


def test_bin_strings_cannot_read_process_environment(workspace: Path) -> None:
    from decepticon.tools.reversing.tools import bin_strings

    result = json.loads(
        bin_strings.invoke({"path": "/proc/self/environ", "category_filter": "text"})
    )
    assert "engagement workspace" in result["error"]


def test_bin_strings_cannot_follow_a_planted_symlink(workspace: Path, tmp_path: Path) -> None:
    from decepticon.tools.reversing.tools import bin_strings

    secret = tmp_path / "credentials.json"
    secret.write_text('{"accessToken": "sk-ant-oat01-operator-secret-value"}')
    (workspace / "sample.bin").symlink_to(secret)
    result = bin_strings.invoke({"path": str(workspace / "sample.bin")})
    assert "operator-secret" not in result
    assert "engagement workspace" in json.loads(result)["error"]


def test_bin_strings_still_reads_workspace_files(workspace: Path) -> None:
    from decepticon.tools.reversing.tools import bin_strings

    sample = workspace / "sample.bin"
    sample.write_bytes(b"\x00\x01http://example.test/api\x00GetProcAddress\x00")
    result = json.loads(bin_strings.invoke({"path": str(sample)}))
    assert "error" not in result


# ── regression guard ───────────────────────────────────────────────────────

# Parameters that name a file or directory on the control-plane filesystem.
FILE_PARAMS = {
    "path",
    "file_path",
    "output_path",
    "zip_path",
    "workspace_path",
    "rules_path",
    "pipe_pane_log_path",
    "binary_path",
    "input_path",
    "report_path",
    "dir_path",
}
# @tool functions whose path parameter never reaches the control-plane
# filesystem. Each entry needs a reason.
NOT_CONTROL_PLANE_FILES = {
    "load_opplan": "reads through the engagement-scoped sandbox backend",
    "check_finding_report": "reads through EngagementFilesystemBackend",
    "kg_add_candidate": "path is only used as a node label",
    "rea_find_tools": "sent to the rea-mcp service, which confines to /workspace",
    "rea_call_tool": "sent to the rea-mcp service, which confines to /workspace",
    "decepticon_start_engagement": (
        "MCP server tool: the operator's own MCP client chooses where the engagement "
        "lives on the host; the agent never supplies it"
    ),
}


def _is_tool(dec: ast.expr) -> bool:
    node = dec.func if isinstance(dec, ast.Call) else dec
    return (node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")) == "tool"


def _confined(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for dec in getattr(node, "decorator_list", []):
        if isinstance(dec, ast.Call) and getattr(dec.func, "id", "") == "confine_paths":
            names.update(a.value for a in dec.args if isinstance(a, ast.Constant))
    return names


def test_every_tool_file_parameter_is_confined() -> None:
    offenders: list[str] = []
    for source in sorted(PACKAGE.rglob("*.py")):
        tree = ast.parse(source.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not any(_is_tool(d) for d in node.decorator_list):
                continue
            params = {a.arg for a in node.args.args + node.args.kwonlyargs} & FILE_PARAMS
            unconfined = params - _confined(node)
            if unconfined and node.name not in NOT_CONTROL_PLANE_FILES:
                offenders.append(
                    f"{source.relative_to(PACKAGE)}:{node.lineno} {node.name}{sorted(unconfined)}"
                )
    assert not offenders, "tool file parameters without @confine_paths:\n" + "\n".join(offenders)

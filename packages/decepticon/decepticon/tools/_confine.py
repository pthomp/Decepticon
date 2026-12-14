"""Confine agent-supplied file paths to the engagement workspace.

Several agent tools run inside the LangGraph (control-plane) process rather
than in the sandbox: binary analysis, report ingestion, evidence sealing and
exports. That process also holds the operator's secrets (provider keys in its
environment, mounted OAuth token files), so a path argument the model chose —
possibly steered by prompt injection from target content — must never reach
outside the engagement workspace. Symlinks are resolved before the check
because the sandbox shares ``/workspace`` and can plant links there.

Roots: ``DECEPTICON_WORKSPACE_PATH`` (default ``/workspace``, the engagement
mount inside the containers) plus ``DECEPTICON_ENGAGEMENT_WORKSPACE`` when set
(the host path the CLI uses outside containers).
"""

from __future__ import annotations

import functools
import inspect
import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

F = TypeVar("F", bound=Callable[..., Any])

_ROOT_ENVS = ("DECEPTICON_WORKSPACE_PATH", "DECEPTICON_ENGAGEMENT_WORKSPACE")
_DEFAULT_ROOT = "/workspace"


class WorkspacePathError(ValueError):
    """A tool path argument points outside the engagement workspace."""


def workspace_roots() -> tuple[Path, ...]:
    """Resolved directories that agent file arguments may live under."""
    raw = [os.environ.get(name, "").strip() for name in _ROOT_ENVS]
    if not raw[0]:
        raw[0] = _DEFAULT_ROOT
    roots: list[Path] = []
    for value in raw:
        if value:
            resolved = Path(value).expanduser().resolve(strict=False)
            if resolved not in roots:
                roots.append(resolved)
    return tuple(roots)


def confine_to_workspace(value: str | os.PathLike[str], *, label: str = "path") -> str:
    """Return the resolved path if it is inside a workspace root, else raise.

    Relative paths are taken relative to the first root. The check runs on the
    fully resolved path (``..`` collapsed, existing symlinks followed), so a
    link planted in the workspace that points at, e.g.,
    ``/root/.claude/.credentials.json`` is rejected.
    """
    raw = os.fspath(value).strip()
    if not raw or "\x00" in raw:
        raise WorkspacePathError(f"{label} is empty or invalid")
    roots = workspace_roots()
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = roots[0] / candidate
    resolved = candidate.resolve(strict=False)
    for root in roots:
        if resolved == root or root in resolved.parents:
            return str(resolved)
    allowed = ", ".join(str(r) for r in roots)
    raise WorkspacePathError(
        f"{label} must be inside the engagement workspace ({allowed}); "
        f"{raw!r} resolves to {str(resolved)!r}"
    )


def confine_paths(*names: str) -> Callable[[F], F]:
    """Decorator: confine the named path parameters of a tool to the workspace.

    Place it directly above ``def`` (under ``@tool`` and other wrappers). It
    keeps the function's signature, so LangChain builds the same tool schema.
    Empty values are left alone (tools use them to mean "default"). A rejected
    path returns a JSON error string instead of running the tool, matching how
    these tools report other failures to the model.
    """
    if not names:
        raise TypeError("confine_paths() needs at least one parameter name")

    def decorate(fn: F) -> F:
        signature = inspect.signature(fn)
        missing = [name for name in names if name not in signature.parameters]
        if missing:
            raise TypeError(f"{fn.__name__} has no parameter(s) {missing} to confine")

        def _confined(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[Any, Any] | str:
            bound = signature.bind_partial(*args, **kwargs)
            for name in names:
                value = bound.arguments.get(name)
                if value is None or (isinstance(value, str) and not value.strip()):
                    continue
                try:
                    bound.arguments[name] = confine_to_workspace(value, label=name)
                except WorkspacePathError as exc:
                    return json.dumps({"error": str(exc), "rejected": {name: str(value)}})
            return bound.args, bound.kwargs

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                result = _confined(args, kwargs)
                if isinstance(result, str):
                    return result
                return await fn(*result[0], **result[1])

            async_wrapper.__confined_paths__ = names  # type: ignore[attr-defined]
            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            result = _confined(args, kwargs)
            if isinstance(result, str):
                return result
            return fn(*result[0], **result[1])

        wrapper.__confined_paths__ = names  # type: ignore[attr-defined]
        return wrapper  # type: ignore[return-value]

    return decorate

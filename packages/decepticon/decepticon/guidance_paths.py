"""Where operator guidance lives.

Operator guidance is injected into the agent's context as a system message,
so whoever can write the inbox can steer the agent. Upstream kept it at
``<workspace>/guidance/inbox.jsonl``, but the workspace is bind-mounted
read-write into the sandbox, where model-directed commands run against
hostile targets. A prompt injection could plant "operator" orders there.

The inbox now lives only in ``DECEPTICON_GUIDANCE_DIR``, which must be a
directory the sandbox cannot write. When it is unset, or points inside the
workspace, steering is off.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

log = logging.getLogger(__name__)

GUIDANCE_DIR_ENV = "DECEPTICON_GUIDANCE_DIR"


def _workspace_roots() -> list[Path]:
    roots = [os.environ.get("DECEPTICON_WORKSPACE_PATH") or "/workspace"]
    if engagement := os.environ.get("DECEPTICON_ENGAGEMENT_WORKSPACE"):
        roots.append(engagement)
    return [Path(r).resolve() for r in roots]


def guidance_dir() -> Path | None:
    """The guidance directory, or None when steering is unavailable."""
    raw = os.environ.get(GUIDANCE_DIR_ENV, "").strip()
    if not raw:
        return None
    path = Path(raw).resolve()
    for root in _workspace_roots():
        if path == root or path.is_relative_to(root):
            log.warning(
                "%s=%s is inside the sandbox-shared workspace %s; operator steering is off",
                GUIDANCE_DIR_ENV,
                raw,
                root,
            )
            return None
    return path

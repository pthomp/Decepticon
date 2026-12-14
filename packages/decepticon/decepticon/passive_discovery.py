"""Passive scope *suggestions* for engagement creation.

When an operator authorizes a root domain, look up the subdomains that already
exist in **public Certificate Transparency logs** (crt.sh) and offer them as
suggestions. Fork policy:

* Off unless ``DECEPTICON_PASSIVE_SCOPE_DISCOVERY`` is ``1``/``true``/``on``/
  ``yes``: the lookup sends the client's domain to a third party.
* Results are never written into the enforced ``plan/roe.json``. A subdomain in
  a CT log can be hosted by someone else, so it becomes in scope only after the
  operator reviews it (``plan/scope-suggestions.json``).

Discovery is best-effort: any network/parse failure yields no suggestions.

Safety: discovered hosts are filtered to the authorized root (only names ending
in ``.<root>`` or equal to it), so CT noise / shared-cert third parties can
never silently widen scope beyond what the operator authorized.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import urllib.request
from collections.abc import Callable
from urllib.parse import quote

from decepticon_core.types.roe import (
    matches_domain_glob,
    normalize_scope_target,
    split_scope_targets,
    wildcard_base_domain,
)

log = logging.getLogger(__name__)

# Bounds so a popular root (thousands of CT entries) can't blow up creation.
_MAX_DISCOVERED = 500
_DEFAULT_TIMEOUT = 15.0

Fetcher = Callable[[str], str]

PASSIVE_DISCOVERY_ENV = "DECEPTICON_PASSIVE_SCOPE_DISCOVERY"


def passive_discovery_enabled() -> bool:
    """True only when the operator opted in to third-party CT lookups."""
    value = os.environ.get(PASSIVE_DISCOVERY_ENV, "").strip().lower()
    return value in {"1", "true", "on", "yes"}


def _crtsh_fetch(url: str, timeout: float = _DEFAULT_TIMEOUT) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "decepticon-roe/1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https host)
        return resp.read().decode("utf-8", "replace")


def _is_plain_hostname(target: str) -> bool:
    """A bare hostname eligible for subdomain discovery (not URL/CIDR/IP/glob)."""
    if not target or "*" in target or "?" in target or "/" in target or "://" in target:
        return False
    try:
        ipaddress.ip_address(target)
        return False
    except ValueError:
        return "." in target


def discover_subdomains(
    root: str,
    *,
    fetch: Fetcher | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> list[str]:
    """Return CT-log subdomains of ``root`` (deduped, filtered to the root).

    Best-effort: returns ``[]`` on any failure. ``fetch`` is injectable so the
    default crt.sh HTTP call can be stubbed in tests.
    """
    root = (root or "").strip().lower().rstrip(".")
    if not _is_plain_hostname(root):
        return []
    fetch = fetch or _crtsh_fetch
    url = f"https://crt.sh/?q={quote('%.' + root)}&output=json"
    try:
        body = fetch(url)
        entries = json.loads(body)
    except Exception as exc:  # noqa: BLE001 — discovery is best-effort
        log.warning("passive discovery failed for %s: %s", root, exc)
        return []
    suffix = "." + root
    found: dict[str, None] = {}
    for entry in entries if isinstance(entries, list) else []:
        name_value = entry.get("name_value", "") if isinstance(entry, dict) else ""
        for name in str(name_value).splitlines():
            host = name.strip().lstrip("*.").lower().rstrip(".")
            if not host or "*" in host:
                continue
            if host == root or host.endswith(suffix):
                found.setdefault(host, None)
            if len(found) >= _MAX_DISCOVERED:
                return list(found)
    return list(found)


def suggest_subdomains(
    targets: list[str],
    *,
    fetch: Fetcher | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> dict[str, list[str]]:
    """CT-discovered hosts per root that the given scope does not already cover.

    Hosts equal to a target, or matched by a ``*.`` glob target, are already in
    scope and are left out. For operator review only: callers must not add the
    result to the enforced scope.
    """
    given = split_scope_targets(targets)
    covered = {normalize_scope_target(t) for t in given}
    globs = [
        normalize_scope_target(t) for t in given if wildcard_base_domain(normalize_scope_target(t))
    ]
    out: dict[str, list[str]] = {}
    for target in given:
        candidate = normalize_scope_target(target)
        root = candidate if _is_plain_hostname(candidate) else wildcard_base_domain(candidate)
        if not root or root in out:
            continue
        found = [
            host
            for host in discover_subdomains(root, fetch=fetch, timeout=timeout)
            if host not in covered and not any(matches_domain_glob(g, host) for g in globs)
        ]
        if found:
            out[root] = found
    return out


def expand_targets(
    targets: list[str],
    *,
    fetch: Fetcher | None = None,
    timeout: float = _DEFAULT_TIMEOUT,
) -> list[str]:
    """Return ``targets`` plus CT-discovered subdomains for each hostname target.

    Plain hostnames, URLs, and git remotes drive discovery against their
    normalized host; ``*.`` subdomain globs drive it against their base domain
    (the glob itself stays in scope). Embedded lists (``"a, b"``) split into
    their targets first. Order-preserving and deduped; the original targets
    always come first so an operator-authored entry is never dropped by
    discovery.
    """
    out: dict[str, None] = {t: None for t in split_scope_targets(targets)}
    for target in list(out):
        candidate = normalize_scope_target(target)
        root = candidate if _is_plain_hostname(candidate) else wildcard_base_domain(candidate)
        if root:
            for host in discover_subdomains(root, fetch=fetch, timeout=timeout):
                if wildcard_base_domain(candidate) and not matches_domain_glob(candidate, host):
                    continue
                out.setdefault(host, None)
    return list(out)

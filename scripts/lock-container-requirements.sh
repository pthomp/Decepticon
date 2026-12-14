#!/usr/bin/env bash
# Regenerate the hash-locked requirement files under containers/requirements/.
# Container pip installs use --require-hashes against these, so a changed or
# substituted package on PyPI fails the build instead of landing in an image.
# Versions shared with the main application follow uv.lock.
set -euo pipefail
cd "$(dirname "$0")/.."
R=containers/requirements
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

uv export --frozen --no-dev --all-extras --no-hashes --no-emit-workspace \
    --no-header --no-annotate >"$tmp/app-constraints.txt"

compile() {
    local name=$1 python=$2; shift 2
    # --no-config: the workspace drops orjson for its own venv; containers need it.
    uv pip compile --no-config --quiet --universal --python-version "$python" --generate-hashes \
        --no-header --custom-compile-command scripts/lock-container-requirements.sh \
        "$@" "$R/$name.in" -o "$R/$name.txt"
}
compile sandbox-daemon 3.13 -c "$tmp/app-constraints.txt"
compile sandbox-web 3.13 -c "$tmp/app-constraints.txt" -c "$R/sandbox-daemon.txt"
compile skillogy 3.13 -c "$tmp/app-constraints.txt"
# The LiteLLM base image ships its own interpreter; lock for 3.10 and newer.
compile litellm-extras 3.10
# Ubuntu 24.04 ships Python 3.12.
compile rea-service 3.12

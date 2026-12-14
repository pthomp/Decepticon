# 0021. Reach sandbox-net through a one-way relay

- **Status:** Proposed
- **Date:** 2026-12-13
- **Deciders:** @pthomp
- **Related:** fork security hardening fix 5; supersedes the dual-homed
  `langgraph` and `neo4j` services in invariant 5 of
  `tests/test_compose_network_isolation.py`

## Context

`langgraph` and `neo4j` were attached to both `decepticon-net` and
`sandbox-net`. Docker bridges are two-way, so the Kali sandbox, which runs
model-directed commands against hostile targets, could open connections to
the LangGraph API on port 2024 (no authentication: it can create runs, read
threads and edit state) and to Neo4j with the admin password that compose
handed the sandbox in its environment.

Nothing in the sandbox image uses Neo4j: KG reads and writes go through
LangGraph's `KGStore`. LangGraph does need to dial three services on
`sandbox-net`: the sandbox daemon (9999), rea-mcp (8082) and the Havoc
teamserver (40056).

## Decision

- `neo4j` leaves `sandbox-net`, and the sandbox no longer receives Neo4j
  credentials.
- `langgraph` leaves `sandbox-net`. A new `sandbox-relay` service (the
  langgraph image running `python -m decepticon.sandbox_relay`) is the only
  dual-homed service. It forwards the three ports above to fixed targets and
  accepts a connection only when its source address resolves from the
  `langgraph` hostname (or loopback, for its healthcheck).

## Consequences

- **Easier:** the sandbox has no route to the LangGraph API or Neo4j.
- **Harder:** a new service LangGraph must reach on `sandbox-net` needs a
  relay route.
- **Given up:** ad-hoc `cypher-shell` queries from the sandbox (the analyst
  prompt no longer suggests them; `cypher-shell` was not installed anyway).
- **Migration:** compose only. `SANDBOX_URL`, `DECEPTICON_REA_URL` and
  `HAVOC_HOST` point at `sandbox-relay`. Havoc TLS verification, when
  enabled, now sees the `sandbox-relay` hostname.

## Alternatives considered

- **LangGraph custom auth:** keeps the network shape but needs a token in
  every client (CLI, web, launcher, SDK, MCP server). Rejected for this
  change as too wide; it remains worth doing for defense in depth.
- **Docker network aliases on the relay** (keep the `sandbox` hostname):
  the relay itself sits on both networks, so its own lookups become
  ambiguous. Rejected.

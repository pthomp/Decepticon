"""The relay that keeps LangGraph off sandbox-net (fork hardening, fix 5)."""

from __future__ import annotations

import asyncio
import socket

import pytest

from decepticon.sandbox_relay import PeerAllowlist, Route, parse_allow, parse_routes, serve


def test_parse_routes() -> None:
    assert parse_routes("9999=sandbox:9999, 8082=rea-mcp:8082") == [
        Route(9999, "sandbox", 9999),
        Route(8082, "rea-mcp", 8082),
    ]


@pytest.mark.parametrize(
    "spec", ["", "9999", "9999=sandbox", "0=sandbox:1", "1=a:1,1=b:2", "x=a:1"]
)
def test_parse_routes_rejects_bad_specs(spec: str) -> None:
    with pytest.raises(ValueError):
        parse_routes(spec)


def test_default_allow_is_langgraph_only() -> None:
    assert parse_allow(None) == ("langgraph",)


def _fake_resolver(table: dict[str, list[str]]):
    def resolve(name, _port):
        if name not in table:
            raise socket.gaierror(name)
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 0)) for ip in table[name]]

    return resolve


def test_allowlist_admits_only_resolved_callers() -> None:
    allow = PeerAllowlist(("langgraph",), resolve=_fake_resolver({"langgraph": ["172.20.0.5"]}))
    assert allow.allows("172.20.0.5")
    assert allow.allows("127.0.0.1")
    assert not allow.allows("172.21.0.3")  # e.g. the sandbox
    assert not allow.allows("not-an-ip")


def test_allowlist_follows_a_restarted_caller() -> None:
    table = {"langgraph": ["172.20.0.5"]}
    allow = PeerAllowlist(("langgraph",), resolve=_fake_resolver(table))
    assert allow.allows("172.20.0.5")
    table["langgraph"] = ["172.20.0.9"]
    assert allow.allows("172.20.0.9")


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def _echo_server() -> tuple[asyncio.Server, int]:
    async def echo(reader, writer):
        writer.write(b"echo:" + await reader.read(100))
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(echo, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]


def test_relay_forwards_allowed_and_drops_refused_callers() -> None:
    async def scenario() -> tuple[bytes, bytes]:
        upstream, upstream_port = await _echo_server()
        listen = _free_port()
        routes = [Route(listen, "127.0.0.1", upstream_port)]

        async def run(allow: PeerAllowlist) -> bytes:
            task = asyncio.create_task(serve(routes, allow, host="127.0.0.1"))
            await asyncio.sleep(0.1)
            try:
                reader, writer = await asyncio.open_connection("127.0.0.1", listen)
                writer.write(b"ping")
                await writer.drain()
                try:
                    return await asyncio.wait_for(reader.read(100), 2)
                except ConnectionResetError:
                    return b""  # a refused caller may see a reset
            finally:
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                await asyncio.sleep(0.05)

        allowed = await run(PeerAllowlist(("langgraph",), resolve=_fake_resolver({})))

        class NoLoopback(PeerAllowlist):
            def allows(self, peer: str) -> bool:
                return False

        refused = await run(NoLoopback(("langgraph",)))
        upstream.close()
        return allowed, refused

    allowed, refused = asyncio.run(scenario())
    assert allowed == b"echo:ping"
    assert refused == b""

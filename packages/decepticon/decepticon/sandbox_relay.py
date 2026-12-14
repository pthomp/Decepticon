"""One-way TCP relay from the management plane to sandbox-net.

LangGraph has to reach a few services that live on ``sandbox-net`` (the
sandbox daemon, rea-mcp, the Havoc teamserver). Attaching LangGraph itself to
``sandbox-net`` also let the sandbox open connections to LangGraph's
unauthenticated API on port 2024. This relay sits on both networks instead,
so LangGraph stays on ``decepticon-net`` only.

Each route listens on a local port and forwards raw TCP to one fixed target,
so TLS (Havoc) passes through untouched. A connection is accepted only when
its source address belongs to one of the allowed hostnames (``langgraph`` by
default) or to loopback, which keeps the sandbox and the other infra
containers from using the relay to command the sandbox daemon.

Configuration (environment):

    DECEPTICON_RELAY_ROUTES  ``listen_port=host:port`` pairs, comma separated
    DECEPTICON_RELAY_ALLOW   hostnames whose addresses may connect
                             (default ``langgraph``)

Run with ``python -m decepticon.sandbox_relay``.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import socket
import time
from dataclasses import dataclass

log = logging.getLogger("decepticon.sandbox_relay")

ROUTES_ENV = "DECEPTICON_RELAY_ROUTES"
ALLOW_ENV = "DECEPTICON_RELAY_ALLOW"
_ALLOW_CACHE_SECONDS = 10.0
_CONNECT_TIMEOUT = 10.0
_CHUNK = 64 * 1024


@dataclass(frozen=True)
class Route:
    listen_port: int
    host: str
    port: int


def parse_routes(spec: str) -> list[Route]:
    """Parse ``9999=sandbox:9999,8082=rea-mcp:8082``; reject anything malformed."""
    routes: list[Route] = []
    seen: set[int] = set()
    for item in (part.strip() for part in spec.split(",")):
        if not item:
            continue
        listen, sep, target = item.partition("=")
        host, sep2, port = target.rpartition(":")
        if not sep or not sep2 or not host:
            raise ValueError(f"bad relay route {item!r}: want listen_port=host:port")
        route = Route(int(listen), host, int(port))
        for value in (route.listen_port, route.port):
            if not 0 < value < 65536:
                raise ValueError(f"bad port in relay route {item!r}")
        if route.listen_port in seen:
            raise ValueError(f"duplicate listen port {route.listen_port}")
        seen.add(route.listen_port)
        routes.append(route)
    if not routes:
        raise ValueError(f"{ROUTES_ENV} is empty")
    return routes


def parse_allow(spec: str | None) -> tuple[str, ...]:
    names = tuple(n.strip() for n in (spec or "langgraph").split(",") if n.strip())
    if not names:
        raise ValueError(f"{ALLOW_ENV} is empty")
    return names


class PeerAllowlist:
    """Addresses of the allowed hostnames, re-resolved every few seconds.

    Containers get new addresses when they restart, so the lookup is
    repeated rather than done once at startup.
    """

    def __init__(self, names: tuple[str, ...], resolve=socket.getaddrinfo) -> None:
        self._names = names
        self._resolve = resolve
        self._addresses: frozenset[str] = frozenset()
        self._expires = 0.0

    def _refresh(self) -> None:
        found: set[str] = set()
        for name in self._names:
            try:
                for info in self._resolve(name, None):
                    found.add(str(ipaddress.ip_address(info[4][0])))
            except (OSError, ValueError):
                continue
        self._addresses = frozenset(found)
        self._expires = time.monotonic() + _ALLOW_CACHE_SECONDS

    def allows(self, peer: str) -> bool:
        try:
            address = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if address.is_loopback:
            return True
        if time.monotonic() >= self._expires or str(address) not in self._addresses:
            # A miss re-resolves once, so a just-restarted caller is not refused.
            self._refresh()
        return str(address) in self._addresses


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while data := await reader.read(_CHUNK):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError) as exc:
        log.debug("pipe terminated due to connection/socket error: %s", exc)
    finally:
        try:
            writer.close()
        except Exception:  # noqa: BLE001 - closing a dead socket
            pass


def _handler(route: Route, allow: PeerAllowlist):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = (writer.get_extra_info("peername") or ("",))[0]
        if not allow.allows(peer):
            log.warning("refused %s on port %d: not an allowed caller", peer, route.listen_port)
            writer.close()
            return
        try:
            up_reader, up_writer = await asyncio.wait_for(
                asyncio.open_connection(route.host, route.port), _CONNECT_TIMEOUT
            )
        except (OSError, TimeoutError) as exc:
            log.info("cannot reach %s:%d: %s", route.host, route.port, exc)
            writer.close()
            return
        await asyncio.gather(_pipe(reader, up_writer), _pipe(up_reader, writer))

    return handle


async def serve(routes: list[Route], allow: PeerAllowlist, host: str = "0.0.0.0") -> None:  # noqa: S104 # nosec B104 - callers are filtered per connection
    servers = [
        await asyncio.start_server(_handler(route, allow), host, route.listen_port)
        for route in routes
    ]
    for route in routes:
        log.info("relay :%d -> %s:%d", route.listen_port, route.host, route.port)
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    routes = parse_routes(os.environ.get(ROUTES_ENV, ""))
    allow = PeerAllowlist(parse_allow(os.environ.get(ALLOW_ENV)))
    asyncio.run(serve(routes, allow))


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""The load balancer in front of two Control Plane replicas, for the full-stack E2E.

A two-replica Control Plane is reached through one address, and the Gateway is given
that address. This stands in for the load balancer there: a plain TCP relay, so the
Gateway's mTLS session runs end to end with whichever replica it reaches and the
certificate it verifies is the replica's own. Each connection goes to the first backend
that accepts it, in the order given, and one line is appended to a log file per
connection:

    <connection number> -> <host:port>

or `-> none` when no backend accepts it, in which case the client connection is closed,
as it would be by a load balancer with no healthy target. When a backend goes away, its
connections close, and the client's reconnect lands on the next backend in order. The
order is fixed, so the harness decides which replica the Gateway reaches by which one it
lists first.

Usage: failover_proxy.py LISTEN_PORT LOG_FILE BACKEND [BACKEND ...]   (backends host:port;
listens on 127.0.0.1)
"""

import asyncio
import sys

CONNECT_TIMEOUT_SECS = 2
CHUNK = 64 * 1024


async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(CHUNK)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, OSError):
        pass
    finally:
        writer.close()


async def main():
    listen_port = int(sys.argv[1])
    log = open(sys.argv[2], "a", buffering=1)
    backends = sys.argv[3:]
    if not backends:
        raise SystemExit("at least one backend is required")
    count = 0

    async def relay(client_reader, client_writer):
        nonlocal count
        count += 1
        number = count
        for backend in backends:
            host, port = backend.rsplit(":", 1)
            try:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(host, int(port)), CONNECT_TIMEOUT_SECS
                )
            except (OSError, asyncio.TimeoutError):
                continue
            log.write(f"{number} -> {backend}\n")
            await asyncio.gather(
                pipe(client_reader, upstream_writer), pipe(upstream_reader, client_writer)
            )
            return
        log.write(f"{number} -> none\n")
        client_writer.close()

    server = await asyncio.start_server(relay, "127.0.0.1", listen_port)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())

#!/usr/bin/env python3
"""TLS in front of plain-HTTP listeners on the runner, for the kind install's sign-in.

With SL_KIND_IDP, run.sh points the Control Plane at an OpenID Provider double, and the
Control Plane chart accepts only https:// for the issuer and for the redirect URI. Neither
the double (tests/fullstack/idp/oidc_double.py) nor the Control Plane's REST port speaks
TLS, so this terminates it with a certificate from the run's CA and passes the bytes
through unchanged, as an operator's TLS terminator would:

    the issuer        https://<kind network gateway>:<port>  ->  the double on 127.0.0.1
    the redirect URI  https://127.0.0.1:<port>               ->  the REST port-forward

Only the Python standard library is needed.

Usage: tls_front.py CERT KEY LISTEN=UPSTREAM...
       (LISTEN and UPSTREAM are HOST:PORT)
"""

import asyncio
import ssl
import sys


def address(text):
    host, port = text.rsplit(":", 1)
    return host, int(port)


async def pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    except (ConnectionError, ssl.SSLError):
        pass
    finally:
        writer.close()


def forwarder(upstream):
    async def forward(reader, writer):
        try:
            up_reader, up_writer = await asyncio.open_connection(*upstream)
        except OSError:
            writer.close()
            return
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))
    return forward


async def main(cert, key, routes):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(cert, key)
    servers = []
    for route in routes:
        listen, upstream = route.split("=", 1)
        servers.append(await asyncio.start_server(forwarder(address(upstream)), *address(listen),
                                                  ssl=context, ssl_handshake_timeout=30))
        print(f"TLS front https://{listen} -> {upstream}", flush=True)
    await asyncio.gather(*(server.serve_forever() for server in servers))


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3:]))

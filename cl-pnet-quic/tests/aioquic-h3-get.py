#!/usr/bin/env python3
"""Minimal HTTP/3 GET client for interop runs against pesekey's QUIC server.

Usage: aioquic-h3-get.py HOST PORT PATH
Prints STATUS: <code> and BODY: <text>, exits 0 only when a complete
response arrived. Any failure (no handshake, no response, timeout,
exception) prints ERROR: <what> and exits nonzero, so the Lisp driver
can assert on output rather than on process plumbing.

Certificate verification is off on purpose: the test server uses the
repository's self-signed localhost certificate.
"""
import asyncio
import ssl
import sys

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted


class H3Get(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3 = None
        self.done = asyncio.Event()
        self.status = None
        self.body = b""

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self._h3 = H3Connection(self._quic)
            sid = self._quic.get_next_available_stream_id()
            self._h3.send_headers(
                sid,
                [
                    (b":method", b"GET"),
                    (b":scheme", b"https"),
                    (b":authority", ("%s:%d" % (HOST, PORT)).encode()),
                    (b":path", PATH.encode()),
                ],
                end_stream=True,
            )
            self.transmit()
        if self._h3 is not None:
            for h3event in self._h3.handle_event(event):
                if isinstance(h3event, HeadersReceived):
                    for name, value in h3event.headers:
                        if name == b":status":
                            self.status = value.decode()
                elif isinstance(h3event, DataReceived):
                    self.body += h3event.data
                    if h3event.stream_ended:
                        self.done.set()


async def main():
    config = QuicConfiguration(alpn_protocols=["h3"], verify_mode=ssl.CERT_NONE)
    async with connect(
        HOST, PORT, configuration=config, create_protocol=H3Get
    ) as client:
        try:
            await asyncio.wait_for(client.done.wait(), timeout=10)
        except asyncio.TimeoutError:
            print("ERROR: no complete response in 10s (status=%s)" % client.status)
            return 2
        print("STATUS: %s" % client.status)
        print("BODYLEN: %d" % len(client.body))
        print("BODY: %s" % client.body.decode("utf-8", "replace"))
        return 0 if client.status == "200" else 3


if len(sys.argv) != 4:
    print("usage: aioquic-h3-get.py HOST PORT PATH")
    sys.exit(4)
HOST, PORT, PATH = sys.argv[1], int(sys.argv[2]), sys.argv[3]
try:
    sys.exit(asyncio.run(main()))
except Exception as e:  # noqa: BLE001 - every failure mode must be a nonzero exit
    print("ERROR: %s: %s" % (type(e).__name__, e))
    sys.exit(1)

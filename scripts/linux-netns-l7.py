"""Exercise deep inspection over the integration test's veth pair."""

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

HOST_IPV4, PEER_IPV4 = "198.18.0.1", "198.18.0.2"
HOST_IPV6, PEER_IPV6 = "fd42:af::1", "fd42:af::2"
TLS_NAME = "tls.example.test"
CLIENT_HELLO = bytes.fromhex(
    "16 03 01 00 48 01 00 00 44 03 03 "
    "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f "
    "10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f "
    "00 00 02 c0 2f 01 00 00 19 00 00 00 15 00 13 00 00 10"
) + TLS_NAME.encode("ascii")


def tcp_listener(address):
    listener = socket.create_server((address, 443))
    listener.settimeout(5)
    return listener


def send_client_hello(address):
    # sendfile places the TCP payload in skb fragments with veth scatter-gather.
    with tempfile.TemporaryFile() as record:
        record.write(CLIENT_HELLO)
        record.flush()
        with socket.create_connection((address, 443), timeout=5) as connection:
            sent = os.sendfile(connection.fileno(), record.fileno(), 0, len(CLIENT_HELLO))
            assert sent == len(CLIENT_HELLO), sent


def receive_client_hello(listener):
    connection, _ = listener.accept()
    with connection:
        connection.settimeout(5)
        with connection.makefile("rb") as stream:
            received = stream.read(len(CLIENT_HELLO) + 1)
            assert received == CLIENT_HELLO, received.hex()


def send_dns(ipv4, ipv6):
    for family, address, label, query_type in (
        (socket.AF_INET, ipv4, b"dns4", 1),
        (socket.AF_INET6, ipv6, b"dns6", 28),
    ):
        query = bytes.fromhex("1234 0100 0001 0000 0000 0000")
        query += b"\x04" + label + b"\x07example\x04test\x00"
        query += bytes([0, query_type, 0, 1])  # QTYPE, QCLASS (IN)
        with socket.socket(family, socket.SOCK_DGRAM) as sender:
            sender.sendto(query, (address, 53))


def check_history(port):
    cases = (
        ("TCP", 443, TLS_NAME, HOST_IPV4, PEER_IPV4, 40 + len(CLIENT_HELLO)),
        ("UDP", 53, "dns4.example.test", HOST_IPV4, PEER_IPV4, 0),
        ("UDP", 53, "dns6.example.test", HOST_IPV6, PEER_IPV6, 0),
    )
    for protocol, dst_port, domain, host, peer, min_length in cases:
        query = urlencode({"protocol": protocol, "dst_port": dst_port, "domain": domain})
        url = f"http://127.0.0.1:{port}/api/history?{query}"
        expected = {("ingress", peer, host), ("egress", host, peer)}
        deadline = time.monotonic() + 6
        while True:
            with urlopen(url, timeout=2) as response:
                rows = json.load(response)["items"]
            # On TCP, require a payload-sized packet so cached SNI on an ACK
            # or FIN cannot satisfy the check.
            captured = {
                (row["direction"], row["src_ip"], row["dst_ip"])
                for row in rows
                if row["domain"] == domain and row["length"] >= min_length
            }
            if expected <= captured:
                print(f"{protocol} {domain}: ingress and egress captured")
                break
            assert time.monotonic() < deadline, f"{url}: missing {expected - captured}; rows={rows}"
            time.sleep(0.1)


if sys.argv[1:] == ["peer"]:
    with tcp_listener(PEER_IPV4) as listener:
        send_client_hello(HOST_IPV4)
        receive_client_hello(listener)
    send_dns(HOST_IPV4, HOST_IPV6)
else:
    namespace, api_port = sys.argv[1:]
    with tcp_listener(HOST_IPV4) as listener, subprocess.Popen(
        ["ip", "netns", "exec", namespace, sys.executable, str(Path(__file__).resolve()), "peer"]
    ) as peer:
        receive_client_hello(listener)
        send_client_hello(PEER_IPV4)
        send_dns(PEER_IPV4, PEER_IPV6)
        status = peer.wait(timeout=6)
        assert status == 0, status
    check_history(api_port)

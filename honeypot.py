#!/usr/bin/env python3
"""
SSH Honeypot
------------
A low-interaction SSH honeypot. It accepts TCP connections, presents an
SSH server banner, records every login attempt (username, password, client
IP, client SSH version) to a JSON-lines log file, and always rejects the
login. Nothing an attacker sends is ever executed on the host.

For educational and defensive research only.
"""

import argparse
import json
import logging
import os
import socket
import sys
import threading
import time
from datetime import datetime, timezone

import paramiko

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 2222
DEFAULT_LOG = os.path.join("logs", "attacks.jsonl")
DEFAULT_HOST_KEY = "host_key.pem"

FAKE_SERVER_VERSION = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
MAX_CONNECTIONS = 100      # max simultaneous attackers
SOCKET_TIMEOUT = 60        # seconds of inactivity before dropping a client
CHANNEL_WAIT = 10          # seconds to wait for a channel request

log_lock = threading.Lock()
console_log = logging.getLogger("honeypot")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log_event(log_path, event_type, src_ip, src_port, **details):
    """Write one event as a JSON line and print it to the console."""
    event = {
        "timestamp": utc_now(),
        "event": event_type,
        "src_ip": src_ip,
        "src_port": src_port,
    }
    event.update(details)

    with log_lock:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")

    detail_text = " ".join(f"{k}={v!r}" for k, v in details.items())
    console_log.info("%-16s %s:%s %s", event_type, src_ip, src_port, detail_text)


class HoneypotSSHServer(paramiko.ServerInterface):
    """Fake SSH server: records login attempts and rejects all of them."""

    def __init__(self, src_ip, src_port, log_path):
        self.src_ip = src_ip
        self.src_port = src_port
        self.log_path = log_path
        self.attempts = 0

    def check_auth_password(self, username, password):
        self.attempts += 1
        log_event(
            self.log_path, "login_attempt", self.src_ip, self.src_port,
            username=username, password=password, attempt=self.attempts,
        )
        return paramiko.AUTH_FAILED

    def check_auth_none(self, username):
        log_event(
            self.log_path, "auth_none", self.src_ip, self.src_port,
            username=username,
        )
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username):
        return "password"

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


def handle_client(client_sock, addr, host_key, log_path):
    """Run one SSH session with an attacker and log everything about it."""
    src_ip, src_port = addr
    started = time.monotonic()
    transport = None
    server = None

    log_event(log_path, "connection", src_ip, src_port)
    try:
        client_sock.settimeout(SOCKET_TIMEOUT)
        transport = paramiko.Transport(client_sock)
        transport.local_version = FAKE_SERVER_VERSION
        transport.add_server_key(host_key)

        server = HoneypotSSHServer(src_ip, src_port, log_path)
        transport.start_server(server=server)

        # Auth never succeeds, so this normally returns None after the timeout.
        channel = transport.accept(CHANNEL_WAIT)
        if channel is not None:
            channel.close()

    except (paramiko.SSHException, EOFError, OSError) as exc:
        console_log.debug("Session %s:%s ended: %s", src_ip, src_port, exc)

    finally:
        log_event(
            log_path, "disconnect", src_ip, src_port,
            duration_s=round(time.monotonic() - started, 2),
            attempts=server.attempts if server else 0,
            client_version=transport.remote_version if transport else None,
        )
        if transport is not None:
            transport.close()
        client_sock.close()


def load_or_create_host_key(path):
    """Load the RSA host key, or generate one on first run."""
    if os.path.exists(path):
        return paramiko.RSAKey.from_private_key_file(path)

    console_log.info("No host key found. Generating a new one at %s", path)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(path)
    return key


def _worker(client_sock, addr, host_key, log_path, slots):
    try:
        handle_client(client_sock, addr, host_key, log_path)
    finally:
        slots.release()


def serve(host, port, log_path, host_key_path):
    log_dir = os.path.dirname(log_path)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)

    host_key = load_or_create_host_key(host_key_path)
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((host, port))
    except PermissionError:
        console_log.error(
            "Permission denied on port %s. Use a port above 1024 (default 2222) "
            "or run with sudo on Linux/macOS.", port,
        )
        sys.exit(1)
    except OSError as exc:
        console_log.error("Cannot bind to %s:%s - %s", host, port, exc)
        sys.exit(1)

    sock.listen(100)
    console_log.info("Honeypot listening on %s:%s", host, port)
    console_log.info("Logging events to %s", log_path)
    console_log.info("Press Ctrl+C to stop.")

    try:
        while True:
            client_sock, addr = sock.accept()
            if not slots.acquire(blocking=False):
                console_log.warning("Too many connections, dropping %s", addr[0])
                client_sock.close()
                continue
            threading.Thread(
                target=_worker,
                args=(client_sock, addr, host_key, log_path, slots),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        console_log.info("Shutting down honeypot.")
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser(description="SSH honeypot that logs login attempts.")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Address to bind (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to listen on (default: 2222)")
    parser.add_argument("--log", default=DEFAULT_LOG, help="JSON-lines log file (default: logs/attacks.jsonl)")
    parser.add_argument("--host-key", default=DEFAULT_HOST_KEY, help="Host key file (default: host_key.pem)")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    logging.getLogger("paramiko").setLevel(logging.WARNING)

    serve(args.host, args.port, args.log, args.host_key)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Attack simulator for testing the honeypot.
Sends common username/password guesses to a honeypot you run yourself.
Only use it against your own honeypot (default: 127.0.0.1:2222).
"""

import argparse
import time

import paramiko

USERNAMES = ["root", "admin", "ubuntu", "test", "user", "pi", "oracle"]
PASSWORDS = ["123456", "password", "admin", "root", "toor", "letmein", "qwerty", "12345678"]


def try_login(host, port, username, password, timeout):
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            host,
            port=port,
            username=username,
            password=password,
            look_for_keys=False,
            allow_agent=False,
            timeout=timeout,
            auth_timeout=timeout,
            banner_timeout=timeout,
        )
        print(f"[?] {username}:{password} unexpectedly accepted")
    except paramiko.AuthenticationException:
        print(f"[-] {username}:{password} rejected (logged by honeypot)")
    except Exception as exc:
        print(f"[!] {username}:{password} error: {exc}")
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description="Send test login attempts to the honeypot.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2222)
    parser.add_argument("--timeout", type=float, default=5)
    parser.add_argument("--delay", type=float, default=0.3, help="Seconds between attempts")
    args = parser.parse_args()

    print(f"Sending test attempts to {args.host}:{args.port} ...\n")
    for username in USERNAMES:
        for password in PASSWORDS:
            try_login(args.host, args.port, username, password, args.timeout)
            time.sleep(args.delay)
    print("\nDone. Check the honeypot console and logs/attacks.jsonl.")


if __name__ == "__main__":
    main()

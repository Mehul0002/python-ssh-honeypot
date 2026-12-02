# SSH Honeypot

A low-interaction SSH honeypot written in Python. It presents a fake SSH server on a non-standard port, records every login attempt (IP address, username, password, and client SSH version) to a JSON-lines log file, and rejects all logins. Attackers never get a shell, and nothing they send is executed.

A companion **Streamlit dashboard** reads the log file and shows attack statistics in your browser.

> **Disclaimer:** This project is for education and defensive security research only. Run it only on systems and networks you own or are authorized to test.

---

## Features

- Fake SSH server built on [Paramiko](https://www.paramiko.org/) with an OpenSSH-style banner
- Logs every connection, login attempt, and disconnect
- Stores events as JSON lines (`logs/attacks.jsonl`), which are easy to parse
- Auto-generates an RSA host key on first run
- Limits simultaneous connections and times out idle clients
- Includes an attack simulator to test the honeypot locally
- Streamlit dashboard with metrics, charts, top IPs, usernames, passwords, and CSV export

---

## Requirements

- Python 3.8 or newer
- pip (comes with Python)
- Windows, Linux, or macOS

Check your Python version:

```bash
python --version
```

On some Linux and macOS systems, use `python3` instead of `python`.

---

## Installation

### Step 1: Get the project

Either clone the repository:

```bash
git clone https://github.com/Mehul0002/python-ssh-honeypot.git
cd python-ssh-honeypot
```

Or download the ZIP from GitHub, extract it, and open a terminal inside the `python-ssh-honeypot` folder.

### Step 2: Create a virtual environment (recommended)

**Linux / macOS:**

```bash
python3 -m venv venv
source venv/bin/activate
```

**Windows (Command Prompt or PowerShell):**

```bash
python -m venv venv
venv\Scripts\activate
```

After activation, you should see `(venv)` at the start of your terminal line.

### Step 3: Install dependencies

```bash
pip install -r requirements.txt
```

This installs `paramiko`, `streamlit`, and `pandas`.

---

## Usage

You need **two terminals** for the full demo: one for the honeypot and one for the attack simulator. Optionally, a third for the dashboard.

### Step 1: Start the honeypot (Terminal 1)

Make sure your virtual environment is active, then run:

```bash
python honeypot.py
```

Expected output:

```
2026-01-01 12:00:00 [INFO] No host key found. Generating a new one at host_key.pem
2026-01-01 12:00:01 [INFO] Honeypot listening on 0.0.0.0:2222
2026-01-01 12:00:01 [INFO] Logging events to logs/attacks.jsonl
2026-01-01 12:00:01 [INFO] Press Ctrl+C to stop.
```

The first run creates `host_key.pem` (the server's SSH key) and the `logs/` folder automatically.

**Command-line options:**

| Option | Default | Description |
|---|---|---|
| `--host` | `0.0.0.0` | Address to listen on. Use `127.0.0.1` to accept only local connections. |
| `--port` | `2222` | Port to listen on |
| `--log` | `logs/attacks.jsonl` | Path to the log file |
| `--host-key` | `host_key.pem` | Path to the SSH host key |

Example with custom options:

```bash
python honeypot.py --port 2223 --log logs/mylog.jsonl
```

### Step 2: Send test attacks (Terminal 2)

Open a new terminal, activate the virtual environment again, and run:

```bash
python attack_simulator.py
```

This sends about 56 fake login attempts to `127.0.0.1:2222`. Each one is rejected and logged. The honeypot terminal will show lines like this:

```
2026-01-01 12:00:05 [INFO] connection       127.0.0.1:53412
2026-01-01 12:00:05 [INFO] login_attempt    127.0.0.1:53412 username='root' password='123456' attempt=1
2026-01-01 12:00:06 [INFO] disconnect       127.0.0.1:53413 duration_s=0.12 attempts=1 client_version='SSH-2.0-paramiko_3.4.0'
```

### Step 3: Start the dashboard (Terminal 3, optional)

Make sure the honeypot has logged some events first, then run:

```bash
streamlit run dashboard.py
```

Streamlit opens the dashboard at `http://localhost:8501` in your browser. Click **Refresh data** in the sidebar to load new events.

To stop any program, press `Ctrl+C` in its terminal.

---

## Log format

Each line in `logs/attacks.jsonl` is one JSON event. Example:

```json
{"timestamp": "2026-01-01T12:00:05+00:00", "event": "login_attempt", "src_ip": "203.0.113.45", "src_port": 53412, "username": "root", "password": "toor", "attempt": 1}
```

| Event | Meaning |
|---|---|
| `connection` | A TCP client connected |
| `login_attempt` | A password login was tried (includes username and password) |
| `auth_none` | Client tried logging in without credentials |
| `disconnect` | Session ended (includes duration, attempt count, and client SSH version) |

You can read the log with standard tools:

```bash
# Count login attempts per IP (Linux/macOS)
grep login_attempt logs/attacks.jsonl | grep -o '"src_ip": "[^"]*"' | sort | uniq -c | sort -rn
```

---

## Testing on a real network (optional)

If you want the honeypot reachable from other machines on your LAN or VPS:

1. Make sure your firewall allows the honeypot port (for example, TCP 2222).
2. Run the honeypot with `--host 0.0.0.0`, which is the default.
3. From another machine, connect to test it:
   ```bash
   ssh -p 2222 anyuser@YOUR_IP_ADDRESS
   ```
   Any password will be rejected, and the attempt will be logged.

**Do not run this on port 22 of a machine where you also use real SSH.** If you want to expose it to the internet, use a dedicated VM or a container, and keep your real SSH service on a separate port with key-based login only.

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `ModuleNotFoundError: No module named 'paramiko'` | Activate your virtual environment, then run `pip install -r requirements.txt` |
| `Permission denied` when starting | Use the default port 2222 (no admin needed). Ports below 1024 need `sudo` on Linux/macOS. |
| `Address already in use` | Another program is using the port. Use `--port 2223` or stop the other program. |
| `Connection refused` in the simulator | Start `honeypot.py` first, and confirm it's listening on the same port. |
| Dashboard says "No events yet" | Run `attack_simulator.py` or connect to the honeypot, then click **Refresh data**. |
| `streamlit: command not found` | Activate the virtual environment, or run `python -m streamlit run dashboard.py` |
| Windows firewall popup | Allow Python on private networks for local testing. |

---

## Project structure

```
python-ssh-honeypot/
├── honeypot.py           # Main SSH honeypot server
├── attack_simulator.py   # Sends test login attempts
├── dashboard.py          # Streamlit web dashboard
├── requirements.txt      # Python dependencies
├── .gitignore            # Files to exclude from git
├── LICENSE               # MIT license
└── README.md             # This file
```

Files created at runtime (ignored by git):

- `host_key.pem`: the honeypot's SSH host key
- `logs/attacks.jsonl`: the event log

---

## Security notes

- The honeypot never executes commands from attackers and never grants access.
- Passwords entered by attackers are stored in plain text in the log. Treat the log file as sensitive. Do not reuse these values, and do not publish raw logs that might contain real credentials from your own systems.
- Keep the honeypot isolated: use a VM, container, or separate machine.
- Delete `host_key.pem` and `logs/` before sharing the project publicly.

---

## Ideas for improvement

- Add GeoIP lookup for attacker countries
- Send alerts to Telegram, Discord, or email for new attackers
- Add an HTTP honeypot module
- Dockerize the project for easy deployment

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

# SSH Brute-Force Honeypot

A lightweight, low-interaction SSH honeypot written in Python using `paramiko`. It mimics an OpenSSH Ubuntu server, completes the SSH key exchange, and logs incoming connections, password attempts, and public key fingerprints to rotating JSONL files for analysis.

By default, logins are locked down (`ALLOW_SHELL = False`) so automated scanners and bots can cycle through their credential wordlists while being safely rejected.

## Features

- **Realistic SSH Handshake:** Presents an `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` banner and automatically generates/reuses a 2048-bit RSA host key (`data/server.key`).
- **Credential & Key Capture:** Logs every username, password, and SSH public key fingerprint attempted.
- **Brute-Force Lock-Down:** Rejects all authentication attempts by default (`ALLOW_SHELL = False`), with an optional fake shell mode for local testing.
- **Abuse & Resource Protection:**
  - Caps concurrent connections (`MAX_CONCURRENT_CONNECTIONS = 50`).
  - Rate-limits bursts per IP (`MAX_CONNECTIONS_PER_IP = 15` per `60` seconds).
  - Rotates `data/honeypot_events.jsonl` at `10 MB` (keeping up to 5 backups).
- **Hardened Container Setup:** Runs as a non-root user inside a read-only container with Linux capabilities dropped.

## Project Structure

```text
.
├── ssh_honeypot.py        # Main SSH honeypot server
├── analyze_logs.py        # Summarizes top IPs, usernames, and passwords
├── requirements.txt       # Python dependencies
├── Dockerfile             # Non-root container image definition
├── docker-compose.yml     # Hardened container deployment (maps 22 -> 2222)
├── .gitignore             # Excludes keys, logs, data/, and .venv/
└── data/                  # Runtime host key and JSONL logs (git-ignored)
```

---

## Option 1: Run Locally with Python

### 1. Set up the virtual environment

If you don't already have `.venv` created and activated:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 2. Start the honeypot

```bash
python ssh_honeypot.py
```

The server listens on `0.0.0.0:2222` by default and writes logs and `server.key` into `data/`.

### 3. Test locally

In a second terminal, connect to port `2222` and enter any test password:

```bash
ssh -p 2222 admin@127.0.0.1
```

Stop the server anytime with `Ctrl+C`.

---

## Option 2: Run with Docker (Recommended for Server Deployment)

`docker-compose.yml` maps external port `22` to the container's port `2222` so automated internet scanners hit it without running Python as `root`.

> **Important:** Before binding port `22`, move your host machine's real SSH service to a different port (with key-only authentication) so you don't lock yourself out.

### Build and start in the background

```bash
mkdir -p data
docker compose up -d --build
```

### View live logs

```bash
docker compose logs -f
```

### Stop the container

```bash
docker compose down
```

---

## Analyzing Captured Logs

Use `analyze_logs.py` to print total connections, unique IPs, password attempt counts, and the top 10 IPs, usernames, and passwords:

```bash
.venv/bin/python analyze_logs.py
```

Or pass a specific log file path:

```bash
.venv/bin/python analyze_logs.py data/honeypot_events.jsonl
```

---

## Configuration

You can adjust the behavior at the top of `ssh_honeypot.py`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `PORT` | `2222` | Listening port inside the app/container |
| `ALLOW_SHELL` | `False` | `False` rejects all logins; `True` enables the fake shell |
| `MAX_CONCURRENT_CONNECTIONS` | `50` | Maximum simultaneous client threads |
| `RATE_LIMIT_WINDOW` | `60` | Time window (seconds) for per-IP rate limiting |
| `MAX_CONNECTIONS_PER_IP` | `15` | Max connections allowed per IP within the window |
| `HONEYPOT_DATA_DIR` | `data` | Env var to override where `server.key` and logs are stored |

## Safety Notes

- **Use an isolated host:** Deploy on a dedicated, disposable cloud VM rather than port-forwarding your home network.
- **Restrict outbound traffic:** Configure your cloud firewall to block unnecessary outbound connections from the honeypot host.
- **Keep secrets out of Git:** `.gitignore` is configured to exclude `data/`, `*.key`, `*.jsonl*`, `.env*`, and `.venv/` so host keys and captured logs are never committed.

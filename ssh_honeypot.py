from collections import defaultdict
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
import json
import logging
import os
import socket
import threading
import time
import paramiko

HOST = "0.0.0.0"
PORT = 2222
DATA_DIR = os.getenv("HONEYPOT_DATA_DIR", "data")
os.makedirs(DATA_DIR, exist_ok=True)
HOST_KEY_PATH = os.path.join(DATA_DIR, "server.key")
LOG_FILE = os.path.join(DATA_DIR, "honeypot_events.jsonl")
SSH_BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"

# Lock-down & safety settings
ALLOW_SHELL = False  # False = reject all logins, log brute-force attempts only
MAX_CONCURRENT_CONNECTIONS = 50
RATE_LIMIT_WINDOW = 60  # seconds
MAX_CONNECTIONS_PER_IP = 15

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logging.getLogger("paramiko").setLevel(logging.WARNING)

# Thread-safe rotating logger for structured JSONL events
event_logger = logging.getLogger("honeypot_events")
event_logger.setLevel(logging.INFO)
event_logger.propagate = False
event_handler = RotatingFileHandler(
    LOG_FILE, maxBytes=10 * 1024 * 1024, backupCount=5, encoding="utf-8"
)
event_handler.setFormatter(logging.Formatter("%(message)s"))
event_logger.addHandler(event_handler)

connection_semaphore = threading.Semaphore(MAX_CONCURRENT_CONNECTIONS)
rate_limit_lock = threading.Lock()
ip_timestamps: dict[str, list[float]] = defaultdict(list)


def log_event(event_type: str, **details: object) -> None:
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event_type,
        **details,
    }
    event_logger.info(json.dumps(record))


def is_rate_limited(client_ip: str) -> bool:
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW
    with rate_limit_lock:
        recent = [t for t in ip_timestamps[client_ip] if t > cutoff]
        if len(recent) >= MAX_CONNECTIONS_PER_IP:
            ip_timestamps[client_ip] = recent
            return True
        recent.append(now)
        ip_timestamps[client_ip] = recent
        return False


def load_or_generate_host_key(path: str = HOST_KEY_PATH) -> paramiko.RSAKey:
    if os.path.exists(path):
        return paramiko.RSAKey(filename=path)
    logging.info(f"Generating new 2048-bit RSA host key at {path}...")
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(path)
    return key


def execute_fake_command(cmd: str, username: str) -> tuple[str, bool]:
    parts = cmd.strip().split()
    if not parts:
        return "", False
    base = parts[0]
    if base in ("exit", "logout"):
        return "logout\r\n", True
    if base == "whoami":
        return f"{username}\r\n", False
    if base == "id":
        uid = "0" if username == "root" else "1000"
        return f"uid={uid}({username}) gid={uid}({username}) groups={uid}({username})\r\n", False
    if base == "pwd":
        home = "/root" if username == "root" else f"/home/{username}"
        return f"{home}\r\n", False
    if base == "uname":
        return "Linux ubuntu-prod 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux\r\n", False
    if base == "ls":
        return "backup.tar.gz  notes.txt  scripts\r\n", False
    return f"bash: {base}: command not found\r\n", False


class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, client_ip: str) -> None:
        self.client_ip = client_ip
        self.event = threading.Event()
        self.username = "unknown"
        self.mode: str | None = None
        self.exec_command: str | None = None

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_auth_password(self, username: str, password: str) -> int:
        self.username = username
        logging.info(f"[{self.client_ip}] Password attempt -> user={username!r}, password={password!r}")
        log_event("auth_password", client_ip=self.client_ip, username=username, password=password)
        return paramiko.AUTH_SUCCESSFUL if ALLOW_SHELL else paramiko.AUTH_FAILED

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        fingerprint = key.get_fingerprint().hex()
        logging.info(f"[{self.client_ip}] Public key attempt -> user={username!r}, fp={fingerprint}")
        log_event(
            "auth_publickey",
            client_ip=self.client_ip,
            username=username,
            key_type=key.get_name(),
            fingerprint=fingerprint,
        )
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if ALLOW_SHELL and kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: bytes,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        modes: bytes,
    ) -> bool:
        return ALLOW_SHELL

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        if not ALLOW_SHELL:
            return False
        self.mode = "shell"
        self.event.set()
        return True

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        if not ALLOW_SHELL:
            return False
        self.exec_command = command.decode("utf-8", errors="replace")
        self.mode = "exec"
        self.event.set()
        return True


def run_fake_shell(channel: paramiko.Channel, client_ip: str, username: str) -> None:
    prompt_char = "#" if username == "root" else "$"
    prompt = f"{username}@ubuntu-prod:~{prompt_char} "
    channel.sendall(b"Welcome to Ubuntu 22.04.3 LTS\r\n" + prompt.encode("utf-8"))

    buffer = ""
    channel.settimeout(60.0)
    while True:
        try:
            data = channel.recv(1024)
            if not data:
                break
            for ch in data.decode("utf-8", errors="replace"):
                if ch in ("\r", "\n"):
                    channel.sendall(b"\r\n")
                    cmd = buffer.strip()
                    buffer = ""
                    if cmd:
                        log_event("shell_command", client_ip=client_ip, username=username, command=cmd)
                        output, should_exit = execute_fake_command(cmd, username)
                        if output:
                            channel.sendall(output.encode("utf-8"))
                        if should_exit:
                            return
                    channel.sendall(prompt.encode("utf-8"))
                elif ch in ("\x7f", "\x08") and buffer:
                    buffer = buffer[:-1]
                    channel.sendall(b"\b \b")
                elif ch == "\x03":
                    buffer = ""
                    channel.sendall(b"^C\r\n" + prompt.encode("utf-8"))
                elif ch == "\x04" and not buffer:
                    return
                elif ch.isprintable():
                    buffer += ch
                    channel.sendall(ch.encode("utf-8"))
        except socket.timeout:
            break


def handle_client(
    conn: socket.socket, addr: tuple[str, int], host_key: paramiko.RSAKey
) -> None:
    client_ip, client_port = addr
    transport = None
    try:
        logging.info(f"Connection from {client_ip}:{client_port}")
        log_event("connection", client_ip=client_ip, client_port=client_port)

        transport = paramiko.Transport(conn)
        transport.local_version = SSH_BANNER
        transport.add_server_key(host_key)

        server = HoneypotServer(client_ip)
        transport.start_server(server=server)

        channel = transport.accept(20)
        if channel is None or not ALLOW_SHELL:
            return

        server.event.wait(10)
        if not server.event.is_set():
            channel.close()
            return

        if server.mode == "exec" and server.exec_command is not None:
            log_event("exec_command", client_ip=client_ip, username=server.username, command=server.exec_command)
            output, _ = execute_fake_command(server.exec_command, server.username)
            if output:
                channel.sendall(output.replace("\r\n", "\n").encode("utf-8"))
            channel.send_exit_status(0)
            channel.close()
        elif server.mode == "shell":
            run_fake_shell(channel, client_ip, server.username)
            channel.send_exit_status(0)
            channel.close()
    except paramiko.SSHException as e:
        logging.warning(f"[{client_ip}:{client_port}] SSH error: {e}")
    except OSError as e:
        logging.error(f"[{client_ip}:{client_port}] Socket error: {e}")
    finally:
        if transport is not None:
            transport.close()
        conn.close()
        connection_semaphore.release()


def start_honeypot() -> None:
    host_key = load_or_generate_host_key()

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen(100)
        logging.info(f"SSH honeypot listening on {HOST}:{PORT} (ALLOW_SHELL={ALLOW_SHELL})...")

        try:
            while True:
                conn, addr = server.accept()
                client_ip = addr[0]

                if is_rate_limited(client_ip):
                    logging.warning(f"[{client_ip}] Rate limit exceeded, dropping connection")
                    conn.close()
                    continue

                if not connection_semaphore.acquire(blocking=False):
                    logging.warning(f"[{client_ip}] Max concurrent connections reached, dropping")
                    conn.close()
                    continue

                thread = threading.Thread(
                    target=handle_client,
                    args=(conn, addr, host_key),
                    daemon=True,
                )
                thread.start()
        except KeyboardInterrupt:
            logging.info("Shutting down honeypot.")


if __name__ == "__main__":
    start_honeypot()

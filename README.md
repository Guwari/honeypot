# SSH Brute-Force Honeypot

A lightweight, low-interaction SSH honeypot written in Python using \`paramiko\`. It mimics an OpenSSH Ubuntu server, completes the SSH key exchange, and logs incoming connections, password attempts, and public key fingerprints to rotating JSONL files for analysis.

By default, logins are locked down (\`ALLOW_SHELL = False\`) so automated scanners and bots can cycle through their credential wordlists while being safely rejected.

## Features

- **Realistic SSH Handshake:** Presents an \`SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\` banner and automatically generates/reuses a 2048-bit RSA host key (\`data/server.key\`).
- **Credential & Key Capture:** Logs attempted usernames, plaintext passwords, and SSH public key fingerprints. Treat captured logs as sensitive.
- **Brute-Force Lock-Down:** Rejects all authentication attempts by default (\`ALLOW_SHELL = False\`), with an optional fake shell mode for local testing.
- **Abuse & Resource Protection:**
  - Caps concurrent connections (\`MAX_CONCURRENT_CONNECTIONS = 50\`).
  - Rate-limits bursts per IP (\`MAX_CONNECTIONS_PER_IP = 15\` per \`60\` seconds).
  - Rotates \`data/honeypot_events.jsonl\` at \`10 MB\` (keeping up to 5 backups).
- **Hardened Container Setup:** Runs as a non-root user inside a read-only container with Linux capabilities dropped.

## Project Structure

~~~text
.
├── ssh_honeypot.py        # Main SSH honeypot server
├── analyze_logs.py        # Summarizes top IPs, usernames, and passwords
├── requirements.txt       # Python dependencies
├── Dockerfile             # Non-root container image definition
├── docker-compose.yml     # Hardened container deployment (maps host 22 -> container 2222)
├── .gitignore             # Excludes keys, logs, data/, and .venv/
└── data/                  # Runtime host key and JSONL logs (git-ignored)
~~~

---

## Option 1: Run Locally with Python

### 1. Set up the virtual environment

If you don't already have \`.venv\` created and activated:

~~~bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
~~~

### 2. Start the honeypot

~~~bash
python ssh_honeypot.py
~~~

The server listens on \`0.0.0.0:2222\` by default and writes logs and \`server.key\` into \`data/\`.

### 3. Test locally

In a second terminal, connect to port \`2222\` and enter a test password:

~~~bash
ssh -p 2222 admin@127.0.0.1
~~~

Stop the server anytime with \`Ctrl+C\`.

---

## Option 2: Run with Docker

The Compose file maps host port \`22\` to the container's port \`2222\`, allowing internet SSH scanners to reach the honeypot without running Python as root.

~~~bash
mkdir -p data
docker compose up -d --build
~~~

View the container's application output:

~~~bash
docker compose logs -f ssh-honeypot
~~~

Stop the container:

~~~bash
docker compose down
~~~

> **Important:** Do not run this public port mapping on a personal computer or a host where port 22 is needed for administration. For an internet-facing deployment, use a dedicated cloud VM and keep its management SSH service closed on port 22.

---

## Option 3: Deploy and expose on an Azure VM

These steps use the Azure portal to create a dedicated Ubuntu VM, manage it with Azure Run Command, and open only TCP port 22 for the honeypot. The Azure portal RunShellScript command executes scripts inside the VM; the steps below are written for its POSIX shell environment and use root-level commands. Do not add \`set -o pipefail\` to these scripts.

### 1. Create the VM

In the Azure portal:

1. Open **Virtual machines** and select **Create > Azure virtual machine**.
2. Under **Project details**, select the subscription and create or select a resource group.
3. Under **Instance details**, choose a VM name, a region allowed by your subscription, and **Ubuntu Server 24.04 LTS - x64**. Choose an available size appropriate for the project; **Standard B2s_v2** worked for this deployment when available.
4. Under **Administrator account**, select **SSH public key** and create a key pair. Download and securely keep the private key if Azure offers it. The guide manages the VM using Azure Run Command, so it does not require opening public SSH for administration.
5. Under **Inbound port rules**, set **Public inbound ports** to **None**. Do not select SSH (22) here.
6. On **Networking**, keep a public IP attached to the VM and create or select a network security group (NSG). Leave internet inbound traffic blocked for now.
7. On **Management**, enable **Auto-shutdown** and choose a short observation window in your local time zone. Azure's auto-shutdown is a recurring daily schedule, so remove the inbound rule and stop the container when the observation is over.
8. Select **Review + create**, review the configuration, and select **Create**.

The VM must be in a region permitted by the subscription's Azure Policy. If a VM size is unavailable, choose another size marked available for that subscription and region.

### 2. Install Docker and Compose

After the VM is running, open the VM in Azure, choose **Operations > Run command > RunShellScript**, paste the following script, and select **Run**:

~~~sh
set -eu
apt-get update
apt-get install -y ca-certificates curl git
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: $(. /etc/os-release && echo "\${UBUNTU_CODENAME:-$VERSION_CODENAME}")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
systemctl enable --now docker
docker compose version
~~~

### 3. Download the project, build it, and close host SSH

In **Run command > RunShellScript**, run:

~~~sh
set -eu
git clone https://github.com/Guwari/honeypot.git /opt/honeypot
cd /opt/honeypot
mkdir -p data
chown -R 1000:1000 data
docker compose build

# Reserve host port 22 for the honeypot.
for unit in ssh.service sshd.service ssh.socket; do
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
done

# Stop here if anything is still listening on host TCP 22.
if ss -lntH | awk '{print $4}' | grep -Eq '(^|:)22$'; then
  echo "ABORT: something is still listening on host TCP 22"
  exit 1
fi
~~~

The Compose file publishes host TCP 22 to the honeypot's container port 2222. Keep host SSH disabled on this VM; use Azure Run Command for administration.

### 4. Add the one inbound NSG rule

In the Azure portal, open the VM's **Networking / Network settings**, find its attached NSG, and add an **Inbound port rule** with these values:

| Setting | Value |
| :--- | :--- |
| Source | Any |
| Source port ranges | \`*\` |
| Destination | Any |
| Service | Custom |
| Destination port ranges | \`22\` |
| Protocol | TCP |
| Action | Allow |
| Priority | \`100\` (or another unused priority before the default deny rule) |
| Name | \`Allow-Honeypot-SSH\` |

Do not add rules for other ports. This rule exposes the honeypot to SSH attempts from any internet IP.

### 5. Start the honeypot

Once the NSG rule is saved, return to **Operations > Run command > RunShellScript** and run:

~~~sh
set -eu
cd /opt/honeypot
docker compose up -d
docker ps --filter name=ssh-honeypot --format '{{.Names}} {{.Status}} {{.Ports}}'
ss -lntp | grep -E ':(22)\b' || true
~~~

The container status should show host port \`22\` mapped to container port \`2222\`, such as \`0.0.0.0:22->2222/tcp\`. The VM is now reachable at its Azure public IP on TCP port 22.

### 6. View captured logs

In Azure, open **Run command > RunShellScript** and run this snapshot command:

~~~sh
tail -n 50 /opt/honeypot/data/honeypot_events.jsonl
~~~

For more lines, replace \`50\` with the number you want. The JSONL file contains structured connection and authentication events. The container's application output is also available with:

~~~sh
cd /opt/honeypot
docker compose logs --tail=50 ssh-honeypot
~~~

In an interactive shell, follow the JSONL log as it grows with:

~~~sh
tail -f /opt/honeypot/data/honeypot_events.jsonl
~~~

Azure's portal RunShellScript returns command output after the script finishes; use \`tail -n\` there for a snapshot rather than leaving \`tail -f\` running.

### 7. End the exposure

First remove the \`Allow-Honeypot-SSH\` inbound rule in the NSG to block new public connections. Then use **Run command > RunShellScript**:

~~~sh
cd /opt/honeypot
docker compose down
~~~

To stop compute billing, use the Azure portal's **Stop** action and confirm the VM shows **Stopped (deallocated)**. Stopping it from inside Ubuntu alone can leave compute billing active. Disks and some networking resources can continue to incur charges while the VM is deallocated. Auto-shutdown does not remove the NSG rule; remove that rule when the public observation period ends.

---

## Analyzing Captured Logs

Use \`analyze_logs.py\` to print total connections, unique IPs, password attempt counts, and the top 10 IPs, usernames, and passwords:

~~~bash
.venv/bin/python analyze_logs.py
~~~

Or pass a specific log file path:

~~~bash
.venv/bin/python analyze_logs.py data/honeypot_events.jsonl
~~~

## Configuration

You can adjust the behavior at the top of \`ssh_honeypot.py\`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| \`PORT\` | \`2222\` | Listening port inside the app/container |
| \`ALLOW_SHELL\` | \`False\` | \`False\` rejects all logins; \`True\` enables the fake shell |
| \`MAX_CONCURRENT_CONNECTIONS\` | \`50\` | Maximum simultaneous client threads |
| \`RATE_LIMIT_WINDOW\` | \`60\` | Time window (seconds) for per-IP rate limiting |
| \`MAX_CONNECTIONS_PER_IP\` | \`15\` | Max connections allowed per IP within the window |
| \`HONEYPOT_DATA_DIR\` | \`data\` | Env var to override where \`server.key\` and logs are stored |

## Safety Notes

- **Use an isolated host:** Deploy on a dedicated, disposable cloud VM rather than port-forwarding a home network.
- **Keep inbound access narrow:** Leave all public inbound ports closed at VM creation; add only the honeypot's TCP 22 rule when observation begins.
- **Keep host SSH closed on port 22:** Manage this deployment through Azure Run Command so the host SSH daemon does not share the honeypot port.
- **Treat captured logs as sensitive:** Password attempts are stored in plaintext. Never use real credentials to test the service, and don't publish or commit captured logs or host keys.
- **Keep secrets out of Git:** \`.gitignore\` excludes \`data/\`, \`*.key\`, \`*.jsonl*\`, \`.env*\`, and \`.venv/\` so host keys and captured logs are not committed.

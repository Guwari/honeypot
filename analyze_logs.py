from collections import Counter
import json
import sys

log_path = sys.argv[1] if len(sys.argv) > 1 else "data/honeypot_events.jsonl"

ips = Counter()
users = Counter()
passwords = Counter()
total_connections = 0
total_auth_attempts = 0

with open(log_path, "r", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        event = json.loads(line)
        etype = event.get("event")

        if etype == "connection":
            total_connections += 1
            ips[event["client_ip"]] += 1
        elif etype == "auth_password":
            total_auth_attempts += 1
            users[event["username"]] += 1
            passwords[event["password"]] += 1

print(f"Total connections:   {total_connections}")
print(f"Unique IPs:          {len(ips)}")
print(f"Password attempts:   {total_auth_attempts}\n")

for label, counter in [("Top IPs", ips), ("Top Usernames", users), ("Top Passwords", passwords)]:
    print(f"--- {label} ---")
    for item, count in counter.most_common(10):
        print(f"  {count:>5}  {item!r}")
    print()

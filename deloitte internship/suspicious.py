import re
from datetime import datetime
import sys

# Timestamp example: 2021-06-25T13:18:00.000Z
TS_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"

logfile = sys.argv[1]

def parse_timestamp(line):
    match = re.search(r'(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)', line)
    if match:
        return datetime.strptime(match.group(1), TS_FORMAT)
    return None

def extract_userid(line):
    match = re.search(r'authorizedUserId:\s*"([^"]+)"', line)
    return match.group(1) if match else None

def is_api(line):
    return "/api/" in line or "machine/status" in line or "factory/status" in line

# Read entire file and split by blank lines into blocks
with open(logfile, "r", encoding="utf-8") as f:
    content = f.read()

blocks = content.strip().split("\n\n")

suspicious_blocks = []

for block in blocks:
    lines = block.strip().split("\n")
    ip_line = lines[0].strip()

    # Check if first line contains an IP
    if not re.match(r'\d+\.\d+\.\d+\.\d+', ip_line):
        continue

    ip = ip_line
    timestamps = []
    user_ids = set()

    for line in lines[1:]:
        if is_api(line):
            ts = parse_timestamp(line)
            if ts:
                timestamps.append(ts)
            uid = extract_userid(line)
            if uid:
                user_ids.add(uid)

    # Need at least 5 API calls to consider suspicious
    if len(timestamps) < 5:
        continue

    # Calculate intervals
    timestamps.sort()
    intervals = [
        (timestamps[i+1] - timestamps[i]).total_seconds()
        for i in range(len(timestamps)-1)
    ]

    # Suspicious if many intervals are exactly the same
    interval_counts = {}
    for x in intervals:
        interval_counts[round(x, 2)] = interval_counts.get(round(x, 2), 0) + 1

    most_common_interval = max(interval_counts.values())

    # ONE RULE: attacker will have VERY consistent intervals
    if most_common_interval >= 4:   # 4+ repeated intervals = automation
        suspicious_blocks.append({
            "ip": ip,
            "intervals": intervals,
            "user_ids": list(user_ids),
            "lines": lines
        })

# Print results
if not suspicious_blocks:
    print("\n🚫 No suspicious blocks found (no automation detected).")
else:
    print("\n🚨 SUSPICIOUS ACTIVITY DETECTED:")
    for b in suspicious_blocks:
        print("\n==============================")
        print(f"💻 IP Address: {b['ip']}")
        print(f"🙍 User IDs: {b['user_ids']}")
        print("⏱ Intervals between API calls:", b['intervals'][:10])
        print("📜 Sample lines:")
        for line in b['lines'][:10]:
            print("   " + line)

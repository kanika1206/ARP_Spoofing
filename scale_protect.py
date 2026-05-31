import subprocess
import time
import datetime
import ipaddress

NETWORK       = "192.168.100.0/24"
GATEWAY_IP    = "192.168.100.1"
SCAN_INTERVAL = 10       # seconds between full network scans
LOG_FILE      = "scale_protect_log.txt"

def log(msg, level="INFO"):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] [{level}] {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def discover_hosts(network):
    """ARP scan entire subnet — returns dict of {ip: mac}"""
    try:
        from scapy.all import ARP, Ether, srp
        net = ipaddress.ip_network(network, strict=False)
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(net))
        ans, _ = srp(pkt, timeout=3, verbose=False)
        hosts = {}
        for _, rcv in ans:
            hosts[rcv.psrc] = rcv.hwsrc.lower()
        return hosts
    except Exception as e:
        log(f"Scan error: {e}", "ERROR")
        return {}

def apply_static_arp(ip, mac):
    """Pin a static ARP entry"""
    try:
        subprocess.run(["arp", "-s", ip, mac],
                       check=True, capture_output=True)
        return True
    except:
        return False

def check_for_conflicts(current_table, known_table):
    """Compare current ARP scan vs known good table"""
    conflicts = []
    for ip, mac in current_table.items():
        if ip in known_table and known_table[ip] != mac:
            conflicts.append({
                "ip"      : ip,
                "known"   : known_table[ip],
                "current" : mac
            })
    return conflicts

# --- Phase 1: Initial discovery ---
log(f"Starting network-wide ARP protection on {NETWORK}")
log("Phase 1: Building known-good ARP table...")

known_good = discover_hosts(NETWORK)

if not known_good:
    log("No hosts found. Check interface and network range.", "ERROR")
    exit(1)

log(f"Discovered {len(known_good)} hosts:")
for ip, mac in sorted(known_good.items()):
    log(f"    {ip:20s}  →  {mac}")

# --- Phase 2: Pin static ARP for all hosts ---
log("\nPhase 2: Applying static ARP entries for all hosts...")
pinned = 0
for ip, mac in known_good.items():
    if apply_static_arp(ip, mac):
        log(f"    Pinned: {ip} → {mac}")
        pinned += 1
    else:
        log(f"    Failed to pin: {ip}", "WARN")

log(f"Successfully pinned {pinned}/{len(known_good)} hosts")

# --- Phase 3: Continuous conflict monitoring ---
log("\nPhase 3: Continuous monitoring started...\n")
scan_count  = 0
alert_count = 0

try:
    while True:
        time.sleep(SCAN_INTERVAL)
        scan_count += 1
        current = discover_hosts(NETWORK)

        # Alert on new unknown hosts
        for ip, mac in current.items():
            if ip not in known_good:
                log(f"NEW HOST DETECTED: {ip} → {mac} "
                    f"(not in baseline table)", "WARN")

        # Check for MAC conflicts
        conflicts = check_for_conflicts(current, known_good)

        if conflicts:
            alert_count += len(conflicts)
            for c in conflicts:
                log(f"MAC CONFLICT DETECTED!", "ALERT")
                log(f"    IP      : {c['ip']}", "ALERT")
                log(f"    Expected: {c['known']}", "ALERT")
                log(f"    Seen    : {c['current']}  ← possible spoofing", "ALERT")
                apply_static_arp(c['ip'], c['known'])
                log(f"    Action  : Re-pinned correct MAC entry", "ALERT")
        else:
            print(f"\r[OK] Scan #{scan_count} — "
                  f"{len(current)} hosts — "
                  f"No conflicts — "
                  f"Total alerts: {alert_count}    ", end="")

except KeyboardInterrupt:
    log(f"\nMonitor stopped. Scans: {scan_count}  Alerts: {alert_count}")

import subprocess
import time
import statistics
import datetime

GATEWAY_IP     = "192.168.100.1"
SAMPLE_SIZE    = 10       # pings to establish baseline
CHECK_INTERVAL = 3        # seconds between checks
THRESHOLD_MULT = 1.8      # alert if RTT exceeds 1.8x baseline
LOG_FILE       = "rtt_log.txt"

def ping_rtt(ip):
    """Returns RTT in ms or None if unreachable"""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", ip],
            capture_output=True, text=True
        )
        for line in result.stdout.split("\n"):
            if "time=" in line:
                rtt = float(line.split("time=")[1].split(" ")[0])
                return rtt
    except:
        pass
    return None

def get_current_mac(ip):
    """Read MAC from ARP cache"""
    try:
        result = subprocess.run(["arp", "-n", ip],
                                capture_output=True, text=True)
        for line in result.stdout.split("\n"):
            if ip in line:
                parts = line.split()
                if len(parts) >= 3:
                    return parts[2]
    except:
        pass
    return None

def log(msg):
    timestamp = datetime.datetime.now().strftime("%H:%M:%S")
    full = f"[{timestamp}] {msg}"
    print(full)
    with open(LOG_FILE, "a") as f:
        f.write(full + "\n")

# --- Establish baseline ---
print(f"[*] Establishing RTT baseline to {GATEWAY_IP}...")
baseline_samples = []
for i in range(SAMPLE_SIZE):
    rtt = ping_rtt(GATEWAY_IP)
    if rtt:
        baseline_samples.append(rtt)
        print(f"    Sample {i+1}: {rtt:.2f} ms")
    time.sleep(0.5)

if len(baseline_samples) < 5:
    print("[!] Could not get enough baseline samples. Is gateway up?")
    exit(1)

baseline_avg = statistics.mean(baseline_samples)
baseline_std = statistics.stdev(baseline_samples)
threshold    = baseline_avg * THRESHOLD_MULT
baseline_mac = get_current_mac(GATEWAY_IP)

print(f"\n[*] Baseline RTT   : {baseline_avg:.2f} ms")
print(f"[*] Std deviation  : {baseline_std:.2f} ms")
print(f"[*] Alert threshold: {threshold:.2f} ms  ({THRESHOLD_MULT}x baseline)")
print(f"[*] Gateway MAC    : {baseline_mac}")
print(f"[*] Monitoring started. Press Ctrl+C to stop.\n")

alert_count  = 0
normal_count = 0

try:
    while True:
        rtt = ping_rtt(GATEWAY_IP)
        current_mac = get_current_mac(GATEWAY_IP)

        if rtt is None:
            log("[!] Gateway unreachable — possible DoS or network issue")
            time.sleep(CHECK_INTERVAL)
            continue

        rtt_anomaly = rtt > threshold
        mac_changed = (current_mac != baseline_mac and
                       current_mac not in [None, "(incomplete)"])

        if rtt_anomaly and mac_changed:
            alert_count += 1
            log(f"[ALERT] BOTH indicators triggered!")
            log(f"        RTT     : {rtt:.2f} ms  (threshold: {threshold:.2f} ms)")
            log(f"        MAC was : {baseline_mac}")
            log(f"        MAC now : {current_mac}  ← ATTACKER")
            log(f"        Confidence: HIGH — likely MITM attack")

        elif rtt_anomaly:
            log(f"[WARN]  RTT spike: {rtt:.2f} ms  (threshold: {threshold:.2f} ms)")
            log(f"        MAC unchanged — could be network congestion")

        elif mac_changed:
            alert_count += 1
            log(f"[ALERT] MAC changed for {GATEWAY_IP}")
            log(f"        Was: {baseline_mac}  →  Now: {current_mac}")

        else:
            normal_count += 1
            print(f"\r[OK]  RTT: {rtt:.2f} ms  |  "
                  f"MAC: {current_mac}  |  "
                  f"Alerts: {alert_count}  |  "
                  f"Normal checks: {normal_count}   ", end="")

        time.sleep(CHECK_INTERVAL)

except KeyboardInterrupt:
    print(f"\n\n[*] Monitor stopped.")
    print(f"[*] Total alerts : {alert_count}")
    print(f"[*] Normal checks: {normal_count}")
    print(f"[*] Log saved to : {LOG_FILE}")

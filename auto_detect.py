import subprocess
import time
import datetime
import os

GATEWAY_IP     = "192.168.100.1"
CHECK_INTERVAL = 2
CONFIRM_COUNT  = 3     # consecutive suspicious checks before alerting
LOG_FILE       = "detection_log.txt"

def get_arp_cache_mac(ip):
    """Read MAC from OS ARP cache"""
    try:
        out = subprocess.check_output(["arp", "-n", ip],
                                      stderr=subprocess.DEVNULL).decode()
        for line in out.split("\n"):
            if ip in line:
                parts = line.split()
                if len(parts) >= 3 and ":" in parts[2]:
                    return parts[2].lower()
    except:
        pass
    return None

def get_direct_arp_mac(ip):
    """Send fresh ARP request — bypasses OS cache"""
    try:
        from scapy.all import ARP, Ether, srp
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        ans, _ = srp(pkt, timeout=2, verbose=False)
        if ans:
            return ans[0][1].hwsrc.lower()
    except:
        pass
    return None

def get_rtt(ip):
    """Single ping RTT in ms"""
    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", ip],
            capture_output=True, text=True
        )
        for line in result.stdout.split("\n"):
            if "time=" in line:
                return float(line.split("time=")[1].split(" ")[0])
    except:
        pass
    return None

def log(msg, level="INFO"):
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    icons = {"INFO": "[*]", "WARN": "[!]", "ALERT": "[ALERT]", "OK": "[OK]"}
    icon = icons.get(level, "[*]")
    line = f"[{ts}] {icon} {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

def send_alert(reason, cache_mac, direct_mac, rtt, baseline_rtt):
    log("="*55, "ALERT")
    log("MITM ATTACK CONFIRMED — HIGH CONFIDENCE", "ALERT")
    log(f"Reason        : {reason}", "ALERT")
    log(f"ARP cache MAC : {cache_mac}", "ALERT")
    log(f"Direct ARP MAC: {direct_mac}", "ALERT")
    log(f"Current RTT   : {rtt:.2f} ms", "ALERT")
    log(f"Baseline RTT  : {baseline_rtt:.2f} ms", "ALERT")
    log(f"RTT increase  : {((rtt/baseline_rtt)-1)*100:.1f}%", "ALERT")
    log("="*55, "ALERT")
    with open("ATTACK_DETECTED.flag", "w") as f:
        f.write(f"attack_detected=True\n")
        f.write(f"cache_mac={cache_mac}\n")
        f.write(f"direct_mac={direct_mac}\n")
        f.write(f"rtt={rtt}\n")
        f.write(f"baseline_rtt={baseline_rtt}\n")

# --- Startup ---
log("Initializing automated ARP attack detector")
log("Getting baseline MAC and RTT...")

baseline_mac = get_direct_arp_mac(GATEWAY_IP)
baseline_rtts = []
for _ in range(5):
    r = get_rtt(GATEWAY_IP)
    if r:
        baseline_rtts.append(r)
    time.sleep(0.3)

baseline_rtt  = sum(baseline_rtts) / len(baseline_rtts) if baseline_rtts else 5.0
rtt_threshold = baseline_rtt * 1.8

log(f"Baseline MAC     : {baseline_mac}")
log(f"Baseline RTT     : {baseline_rtt:.2f} ms")
log(f"RTT alert thresh : {rtt_threshold:.2f} ms")
log("Monitoring... (Ctrl+C to stop)\n")

suspicion_counter = 0
false_pos_cleared = 0

try:
    while True:
        cache_mac  = get_arp_cache_mac(GATEWAY_IP)
        direct_mac = get_direct_arp_mac(GATEWAY_IP)
        rtt        = get_rtt(GATEWAY_IP) or 999

        mac_mismatch   = (cache_mac != baseline_mac)
        direct_changed = (direct_mac != baseline_mac)
        rtt_spike      = (rtt > rtt_threshold)
        indicators     = sum([mac_mismatch, direct_changed, rtt_spike])

        if indicators == 0:
            suspicion_counter = 0
            false_pos_cleared += 1
            if false_pos_cleared % 10 == 0:
                print(f"\r[OK] Normal — RTT:{rtt:.1f}ms  "
                      f"MAC:{cache_mac}  Checks:{false_pos_cleared}    ", end="")

        elif indicators == 1:
            suspicion_counter += 1
            log(f"[SUSPICIOUS] 1/3 indicators. RTT:{rtt:.1f}ms "
                f"MAC_cache:{mac_mismatch} MAC_direct:{direct_changed} "
                f"RTT_spike:{rtt_spike} — monitoring ({suspicion_counter}/3 needed)", "WARN")

        elif indicators == 2:
            suspicion_counter += 1
            log(f"[PROBABLE ATTACK] 2/3 indicators triggered. "
                f"Consecutive: {suspicion_counter}", "WARN")
            if suspicion_counter >= CONFIRM_COUNT:
                send_alert("2/3 indicators for 3+ consecutive checks",
                           cache_mac, direct_mac, rtt, baseline_rtt)
                suspicion_counter = 0

        else:
            send_alert("All 3 indicators triggered simultaneously",
                       cache_mac, direct_mac, rtt, baseline_rtt)
            suspicion_counter = 0

        time.sleep(CHECK_INTERVAL)

except KeyboardInterrupt:
    log("Detector stopped by user")
    log(f"Total clean checks: {false_pos_cleared}")

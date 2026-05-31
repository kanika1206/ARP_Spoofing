# ARP Spoofing — MITM Attack & Defense Lab

**Course:** Information Security  
**Presented to:** Dr. Gaurav Varshney  


---

## What This Is

This is a hands-on lab we built to demonstrate ARP Spoofing — one of the oldest and most misunderstood attacks in network security. Everything runs on three VirtualBox VMs talking to each other on a completely isolated internal network, so there's no risk of affecting any real infrastructure.

The idea was simple: set up a victim, an attacker, and a gateway, then show exactly what happens when someone poisons the ARP cache — from the first forged packet all the way to reading credentials in Wireshark. Then show how to stop it.

We also went a step further and implemented improvements from a 2025 IEEE paper (Oei et al.) which proposed automated detection with false positive handling and RTT-based anomaly detection. So this isn't just a basic arp-spoof-and-defend demo — it has a research component built in.

---

## The Setup

Three VMs, all on VirtualBox Internal Network named `arp-lab`. No internet, no NAT, no leakage.

| Machine | OS | Role | IP |
|---|---|---|---|
| VM1 | Ubuntu 22.04 | Victim | 192.168.100.10 |
| VM2 | Kali Linux | Attacker | 192.168.100.20 |
| VM3 | Ubuntu 22.04 | Gateway / Web Server | 192.168.100.1 |

The Kali machine runs the attack. The Ubuntu victim makes HTTP requests. The Ubuntu gateway serves a simple webpage with a password in the response — that's what we intercept.

---

## Why ARP Is Vulnerable

ARP was designed in 1982 and has never had authentication. When your computer wants to send a packet to an IP address, it broadcasts an ARP request asking "who has this IP?" — and trusts whatever reply it gets, from whoever answers first. There's no verification.

An attacker on the same local network can exploit this by constantly sending forged ARP replies to both the victim and the gateway, telling each one that the other's IP belongs to the attacker's MAC address. Both machines update their ARP caches, and from that point all traffic flows through the attacker's machine. The attacker just needs to forward it along so neither side notices anything is wrong.

This is exactly what our `arp_spoof.py` does — it sends forged replies every 1.5 seconds to both the victim and the gateway at the same time, keeping the poison fresh.

---

## Files in This Repo

**arp_spoof.py** — the attack script. Runs on Kali. Uses Scapy to forge ARP reply packets (opcode=2) and send them bidirectionally. Also handles restoring the ARP tables cleanly when you stop it with Ctrl+C.

**auto_detect.py** — automated detection script. Runs on VM1. Checks three things: the OS ARP cache, a fresh direct ARP query (bypassing cache), and the ICMP round trip time to the gateway. Requires all three to agree before firing a HIGH CONFIDENCE alert — this is how we avoid false positives. When confirmed, it writes an `ATTACK_DETECTED.flag` file that a SIEM could read.

**rtt_monitor.py** — RTT baseline and spike logger. Runs on VM1. First takes 10 ping samples to establish a baseline RTT to the gateway, then continuously monitors for spikes beyond 1.8x that baseline. An extra hop through the attacker's machine reliably increases latency even when IP forwarding is on.

**scale_protect.py** — network-wide protection. Runs on VM3. ARP scans the whole subnet to discover all hosts, pins all their MACs as static entries automatically, then rescans every 10 seconds looking for conflicts. Basically solves the scalability problem of manually running `arp -s` on every host.

**https_server.py** — HTTPS server for Defense 3. Runs on VM3. Wraps a simple Python HTTP server in TLS using a self-signed certificate. Once this is running, Wireshark on the attacker only captures encrypted blobs — the MITM position is achieved but the data is unreadable.

---

## The Attack Flow

Before starting, check the ARP table on VM1. You'll see VM3's real MAC mapped to `192.168.100.1`. That's your baseline.

Start the web server on VM3, open Wireshark on Kali with an `http` filter, then run `arp_spoof.py`. Within a few seconds, check VM1's ARP table again — the gateway IP now maps to Kali's MAC. The poison worked.

Run `curl http://192.168.100.1/` from VM1. Wireshark on Kali shows the full HTTP request and response, including `password=admin123` in plaintext. The victim gets a normal response and has no idea anything happened.

---

## The Defenses

We built four independent defense layers. None of them is complete on its own — that's kind of the point.

**Defense 1 — Static ARP** is the simplest. You manually pin the gateway's real MAC on the victim's machine with `arp -s`. The OS ignores all incoming ARP replies for that entry — the `CM` flag in the ARP table means it's permanent. Run curl again while the attack is still running and Wireshark shows nothing. The attacker keeps sending poison packets but they have zero effect. The problem is this doesn't scale — you'd have to do this on every machine on the network.

**Defense 2 — tcpdump** is about visibility rather than prevention. Run `tcpdump -i enp0s3 arp -n` on VM1 or VM3 while the attack is active. You'll see the forged ARP replies streaming in: both `192.168.100.1` and `192.168.100.10` claiming to be at Kali's MAC address. Two completely different IPs sharing one MAC is a mathematical impossibility on a real network — that's your attack signature right there.

**Defense 3 — HTTPS** addresses the real-world question of what happens if the network layer is already compromised. Generate a self-signed cert on VM3, run `https_server.py`, then test with `curl -k https://192.168.100.1/` from VM1. Change Wireshark's filter to `tcp.port == 443` — you'll see TLSv1.3 Application Data packets, all encrypted. The attacker is still in the middle, still forwarding traffic, but can't read any of it. This is why HTTPS adoption matters even on trusted networks.

**Defense 4 — auto_detect.py** is the research paper contribution. It's the answer to "what if you can't configure every host with static ARP, and you need automated detection?" The script runs continuously on the victim with zero human involvement. It checks three indicators every 2 seconds. One indicator alone is suspicious but not enough — that prevents false alarms from normal network events like a router restart. Two or three indicators confirmed across multiple consecutive checks triggers the HIGH CONFIDENCE alert and writes the flag file. The RTT measurement is particularly useful because even with IP forwarding enabled, routing through an extra machine adds measurable latency.

---

## Running It

The full demo runs in this order:

1. Start the web server on VM3
2. Start `scale_protect.py` on VM3 and wait for it to finish the initial scan
3. Start `rtt_monitor.py` on VM1 — let it collect its baseline samples before doing anything else
4. Start `auto_detect.py` on VM1 in a second terminal
5. Open Wireshark on Kali with `http` filter
6. Run `arp_spoof.py` on Kali
7. Run `curl http://192.168.100.1/` from VM1 and watch Wireshark
8. Apply defenses one at a time while the attack keeps running

A few things to watch out for: the IPs don't persist across reboots unless you configure Netplan, so you'll need to re-add them manually each time. Always get VM3's MAC directly from VM3 using `ip link show enp0s3` — never trust the ARP table on a machine that might already be poisoned. And always stop `arp_spoof.py` with Ctrl+C, not by closing the terminal, so it restores the ARP tables properly.

---

## What We Learned

No single defense is the answer. Static ARP prevents the attack but only if you can configure every host — impossible at scale. tcpdump and auto_detect tell you it's happening but don't stop it. HTTPS protects the data but doesn't remove the attacker from the network path. scale_protect automates the prevention but only covers the machines it knows about when it first scans.

The research paper we implemented (Oei et al., IEEE Access, 2025) makes exactly this point — the solution has to be layered. Their approach combines RTT anomaly detection with ARP cache verification and confirmation thresholds, which is what we implemented in `auto_detect.py`. The main difference between our lab and their paper is they also propose host-side and router-side components working together, which is beyond what we could set up in a 3-VM environment but is referenced in the conclusion of our presentation.

---

## References

- Oei, S., Suyanto, Y., & Pulungan, R. (2025). A Comprehensive Approach for Detecting and Handling MitM-ARP Spoofing Attacks. *IEEE Access*, 13, 115503–115519.
- Al Sukkar, G. et al. (2016). Address Resolution Protocol (ARP): Spoofing Attack and Proposed Defense. *Communications and Network*, 8(3), 118–130.
- Morsy, S. M., & Nashat, D. (2022). D-ARP: An Efficient Scheme to Detect and Prevent ARP Spoofing. *IEEE Access*, 10, 49142–49153.
- Prasad, A., & Chandra, S. (2023). Defending ARP Spoofing-based MitM Attack using Machine Learning and Device Profiling. *IEEE ICCCNT*.
- Bazzi, H. et al. (2024). A Practical Intrusion Detection Approach for ARP Spoofing and MITM in Local Area Networks. *BAU Journal - Science and Technology*, 6(1).

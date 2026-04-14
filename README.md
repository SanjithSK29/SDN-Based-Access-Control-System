# SDN Access Control System

## Overview
A Mininet-based SDN firewall using a POX controller.
Hosts on a whitelist can communicate; unauthorized hosts are silently dropped.

**Topology:**
```
h1 (10.0.0.1) ──┐
h2 (10.0.0.2) ──┤── s1 ── [POX Controller :6633]
h3 (10.0.0.3) ──┤
h4 (10.0.0.4) ──┘  ← BLOCKED (not in whitelist)
```

## Files
| File | Purpose |
|------|---------|
| `controller.py` | POX controller – whitelist firewall logic |
| `topology.py` | Mininet topology (interactive CLI) |
| `test_access_control.py` | Automated test + regression suite |

---

## Setup

### 1. Install dependencies
```bash
sudo apt install mininet python3-pip -y
# Install POX
cd ~
git clone https://github.com/noxrepo/pox.git
```

### 2. Copy the controller
```bash
cp controller.py ~/pox/ext/sdn_access_control.py
```

---

## Running

### Terminal 1 – Start the POX controller
```bash
cd ~/pox
python3 pox.py log.level --DEBUG sdn_access_control
```
You should see: `Access Control Controller started.`

### Terminal 2 – Start Mininet topology
```bash
sudo python3 topology.py
```

### Manual tests inside the Mininet CLI
```
mininet> h1 ping -c 3 h2        # Should WORK  (both authorized)
mininet> h1 ping -c 3 h3        # Should WORK
mininet> h4 ping -c 3 h1        # Should FAIL  (h4 is blocked)
mininet> h4 ping -c 3 h2        # Should FAIL
```

### Check flow rules installed on the switch
```
mininet> sh ovs-ofctl dump-flows s1
```

---

## Automated Tests (Terminal 2 only – no need for topology.py)
```bash
# Make sure POX controller is running first (Terminal 1)
sudo python3 test_access_control.py
```

**Test scenarios:**
1. Authorized hosts (h1, h2, h3) can reach each other
2. Unauthorized host (h4) is blocked from all destinations
3. Regression: policy holds after a burst of repeated traffic

---

## How it works

```
Packet arrives at switch s1
        │
        ▼
  No matching flow rule?
        │
        ▼
  packet_in → POX Controller
        │
   Check src IP
        │
   ┌────┴────┐
   │         │
  In        Not in
whitelist  whitelist
   │         │
   ▼         ▼
Install    Install
ALLOW      DROP rule
rule       (no actions)
priority   priority 200
  100
   │
   ▼
Forward packet
```

## Modifying the whitelist
Edit `controller.py`, find the `WHITELIST` set, add/remove IPs:
```python
WHITELIST = {
    "10.0.0.1",
    "10.0.0.2",
    "10.0.0.3",
    # Add more IPs here
}
```
Restart the POX controller after changes.

## Expected Output (tests)
```
[PASS] h1→h2 (both authorized)
[PASS] h2→h3 (both authorized)
[PASS] h1→h3 (both authorized)
[PASS] h4→h1 (h4 unauthorized)
[PASS] h4→h2 (h4 unauthorized)
...
✓ All tests passed. Access control policy is correct.
```

## References
- [Mininet docs](http://mininet.org/)
- [POX Wiki](https://noxrepo.github.io/pox-doc/html/)
- [OpenFlow 1.0 spec](https://opennetworking.org/wp-content/uploads/2013/04/openflow-spec-v1.0.0.pdf)

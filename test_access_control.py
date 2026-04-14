#!/usr/bin/env python3
"""
SDN Access Control – Test & Regression Suite
=============================================
Runs automatically inside Mininet to verify:
  Scenario 1: Authorized hosts CAN ping each other
  Scenario 2: Unauthorized host (h4) CANNOT ping anyone
  Scenario 3: Regression – policy is consistent after traffic spike

Run with:
    sudo python3 test_access_control.py
(starts its own Mininet, runs tests, prints results, exits)
"""

import sys
import time
from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.log import setLogLevel


# ── Same topology as topology.py ─────────────────────────────────────────────
class AccessControlTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', protocols='OpenFlow10')
        self.addHost('h1', ip='10.0.0.1/24')
        self.addHost('h2', ip='10.0.0.2/24')
        self.addHost('h3', ip='10.0.0.3/24')
        self.addHost('h4', ip='10.0.0.4/24')
        for h in ['h1', 'h2', 'h3', 'h4']:
            self.addLink(h, s1)


# ── Helpers ───────────────────────────────────────────────────────────────────
PASS = "\033[92m[PASS]\033[0m"
FAIL = "\033[91m[FAIL]\033[0m"
INFO = "\033[94m[INFO]\033[0m"

results = []

def ping_test(src, dst, expect_success, label):
    """
    Ping from src host to dst IP.
    expect_success=True  → we expect ping to work  (authorized host)
    expect_success=False → we expect ping to fail  (blocked host)
    """
    dst_ip = dst.IP()
    # 3 packets, 1-second timeout per packet
    output = src.cmd(f"ping -c 3 -W 1 {dst_ip}")
    received = int(output.split(f"{dst_ip}: ")[0].count("64 bytes")) if "64 bytes" in output else 0
    success = received > 0

    if success == expect_success:
        status = PASS
        outcome = "PASS"
    else:
        status = FAIL
        outcome = "FAIL"

    direction = "allowed" if expect_success else "blocked"
    print(f"  {status} {label}: {src.name}({src.IP()}) → {dst.name}({dst_ip}) "
          f"[expected: {direction}, got: {'reachable' if success else 'unreachable'}]")
    results.append((label, outcome))


def check_flow_table(switch, label):
    """Dump and print the OpenFlow flow table of a switch."""
    print(f"\n  {INFO} Flow table on {switch.name} after '{label}':")
    flows = switch.cmd("ovs-ofctl dump-flows s1")
    for line in flows.strip().split("\n"):
        print(f"    {line}")


# ── Main test runner ──────────────────────────────────────────────────────────
def run_tests():
    setLogLevel('warning')   # suppress Mininet noise during tests

    net = Mininet(
        topo=AccessControlTopo(),
        controller=RemoteController('c0', ip='127.0.0.1', port=6633),
        switch=OVSSwitch,
        autoSetMacs=True
    )
    net.start()
    time.sleep(2)   # give controller time to connect and install default rules

    h1, h2, h3, h4 = net.get('h1', 'h2', 'h3', 'h4')
    s1 = net.get('s1')

    print("\n" + "="*60)
    print("  SDN ACCESS CONTROL – TEST REPORT")
    print("="*60)

    # ── SCENARIO 1: Authorized hosts talk to each other ───────────────────
    print("\n[Scenario 1] Authorized hosts should reach each other")
    ping_test(h1, h2, expect_success=True,  label="h1→h2 (both authorized)")
    ping_test(h2, h3, expect_success=True,  label="h2→h3 (both authorized)")
    ping_test(h1, h3, expect_success=True,  label="h1→h3 (both authorized)")

    check_flow_table(s1, "Scenario 1")
    time.sleep(1)

    # ── SCENARIO 2: Unauthorized host is blocked ───────────────────────────
    print("\n[Scenario 2] Unauthorized host (h4) should be blocked")
    ping_test(h4, h1, expect_success=False, label="h4→h1 (h4 unauthorized)")
    ping_test(h4, h2, expect_success=False, label="h4→h2 (h4 unauthorized)")
    ping_test(h4, h3, expect_success=False, label="h4→h3 (h4 unauthorized)")

    # Also check that authorized hosts CAN'T be reached FROM h4
    # but STILL work among themselves
    ping_test(h1, h2, expect_success=True,  label="h1→h2 still works after h4 blocked")

    check_flow_table(s1, "Scenario 2")
    time.sleep(1)

    # ── SCENARIO 3: Regression – policy holds after repeated traffic ───────
    print("\n[Scenario 3] Regression – policy consistency after traffic burst")
    # Send multiple pings to stress-test rule installation
    for i in range(3):
        h1.cmd("ping -c 2 -W 1 10.0.0.2 &")   # background pings
        h4.cmd("ping -c 2 -W 1 10.0.0.1 &")   # h4 tries repeatedly
    time.sleep(4)  # let them finish

    ping_test(h1, h2, expect_success=True,  label="h1→h2 still allowed (regression)")
    ping_test(h4, h1, expect_success=False, label="h4→h1 still blocked (regression)")

    check_flow_table(s1, "Regression")

    # ── Summary ───────────────────────────────────────────────────────────
    print("\n" + "="*60)
    print("  SUMMARY")
    print("="*60)
    passed = sum(1 for _, r in results if r == "PASS")
    failed = sum(1 for _, r in results if r == "FAIL")
    for label, outcome in results:
        mark = PASS if outcome == "PASS" else FAIL
        print(f"  {mark} {label}")
    print(f"\n  Total: {passed} passed, {failed} failed out of {len(results)} tests")
    if failed == 0:
        print(f"\n  \033[92m✓ All tests passed. Access control policy is correct.\033[0m")
    else:
        print(f"\n  \033[91m✗ Some tests failed. Check controller logs.\033[0m")
    print("="*60 + "\n")

    net.stop()
    sys.exit(0 if failed == 0 else 1)


if __name__ == '__main__':
    run_tests()

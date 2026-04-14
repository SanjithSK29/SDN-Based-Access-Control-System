#!/usr/bin/env python3
"""
Mininet Topology for SDN Access Control
========================================
Creates a simple star topology:

    h1 (10.0.0.1) ──┐
    h2 (10.0.0.2) ──┤
                    s1 ── [POX Controller on 127.0.0.1:6633]
    h3 (10.0.0.3) ──┤
    h4 (10.0.0.4) ──┘

h1, h2, h3 are WHITELISTED (can communicate)
h4 is BLOCKED (all its traffic is dropped by the controller)

Run this AFTER starting the POX controller.
"""

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.cli import CLI


class AccessControlTopo(Topo):
    """Star topology: 4 hosts connected to 1 switch."""

    def build(self):
        # Add one OpenFlow switch
        s1 = self.addSwitch('s1', protocols='OpenFlow10')

        # Add hosts with static IPs
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        h4 = self.addHost('h4', ip='10.0.0.4/24')  # ← UNAUTHORIZED

        # Connect all hosts to the switch
        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)
        self.addLink(h4, s1)


def run():
    setLogLevel('info')
    topo = AccessControlTopo()

    # RemoteController = our POX controller running separately
    net = Mininet(
        topo=topo,
        controller=RemoteController('c0', ip='127.0.0.1', port=6633),
        switch=OVSSwitch,
        autoSetMacs=True    # assigns predictable MACs (00:00:00:00:00:01 etc.)
    )

    net.start()
    info("\n*** Topology started.\n")
    info("*** h1=10.0.0.1  h2=10.0.0.2  h3=10.0.0.3  (ALLOWED)\n")
    info("*** h4=10.0.0.4  (BLOCKED - not in whitelist)\n")
    info("*** Opening Mininet CLI. Type 'exit' when done.\n\n")

    CLI(net)       # interactive CLI so you can run tests manually too
    net.stop()


if __name__ == '__main__':
    run()

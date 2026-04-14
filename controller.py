"""
SDN Access Control Controller (POX)
=====================================
This controller acts as a FIREWALL.
It intercepts every new packet and checks if the source host
is on the WHITELIST. If yes → allow. If no → drop.

How OpenFlow works (simplified):
  1. A packet arrives at a switch with no matching rule → sent to controller (packet_in event)
  2. Controller decides: allow or deny
  3. If allow → controller installs a flow rule so future packets are handled by switch directly
  4. If deny  → controller installs a drop rule (no action = drop)
"""

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.util import dpid_to_str
from pox.lib.addresses import IPAddr

log = core.getLogger()

# ─────────────────────────────────────────────
# WHITELIST: only these IPs are allowed to send traffic
# All other sources will be blocked
# ─────────────────────────────────────────────
WHITELIST = {
    "10.0.0.1",   # h1 - authorized
    "10.0.0.2",   # h2 - authorized
    "10.0.0.3",   # h3 - authorized
    # "10.0.0.4" is intentionally NOT here → h4 is BLOCKED
}

# Track which MACs we've seen (for L2 learning so packets are forwarded correctly)
mac_to_port = {}  # { dpid: { mac: port } }


class AccessControlController(object):

    def __init__(self):
        # Listen for OpenFlow events
        core.openflow.addListeners(self)
        log.info("Access Control Controller started.")
        log.info("Whitelisted IPs: %s", WHITELIST)

    # ── Called when a switch connects ──────────────────────────────────────
    def _handle_ConnectionUp(self, event):
        dpid = dpid_to_str(event.dpid)
        log.info("Switch %s connected.", dpid)
        mac_to_port[event.dpid] = {}

        # Install a default "send everything to controller" rule (lowest priority)
        # This ensures every new flow triggers a packet_in event
        msg = of.ofp_flow_mod()
        msg.priority = 0                          # lowest priority = catch-all
        msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
        event.connection.send(msg)
        log.info("Default rule installed on switch %s: send all to controller.", dpid)

    # ── Called when a packet arrives with no matching flow rule ────────────
    def _handle_PacketIn(self, event):
        packet   = event.parsed      # parsed Ethernet frame
        dpid     = event.dpid        # which switch sent this
        in_port  = event.port        # which port it came in on

        if not packet.parsed:
            log.warning("Ignoring incomplete packet.")
            return

        # Learn the MAC → port mapping (L2 learning switch behaviour)
        mac_to_port[dpid][packet.src] = in_port

        # ── Check if this is an IP packet ──────────────────────────────────
        ip_packet = packet.find('ipv4')
        if ip_packet:
            src_ip = str(ip_packet.srcip)
            dst_ip = str(ip_packet.dstip)

            if src_ip in WHITELIST:
                log.info("[ALLOW] %s → %s", src_ip, dst_ip)
                self._install_allow_rule(event, packet, ip_packet)
            else:
                log.warning("[BLOCK] Unauthorized source: %s → %s", src_ip, dst_ip)
                self._install_deny_rule(event, ip_packet)
            return

        # ── Non-IP (ARP, LLDP etc.) → forward normally so hosts can resolve MACs ──
        self._forward_packet(event, packet)

    # ── Install a PERMIT flow rule ─────────────────────────────────────────
    def _install_allow_rule(self, event, packet, ip_packet):
        # Figure out which port to send traffic out of
        dst_mac = packet.dst
        out_port = mac_to_port[event.dpid].get(dst_mac, of.OFPP_FLOOD)

        msg = of.ofp_flow_mod()
        msg.priority   = 100                          # higher than default catch-all
        msg.idle_timeout  = 30                        # remove rule after 30s of inactivity
        msg.hard_timeout  = 120                       # always remove after 2 minutes

        # Match: packets from this specific source IP to this destination IP
        msg.match.dl_type = 0x0800                    # IPv4
        msg.match.nw_src  = ip_packet.srcip
        msg.match.nw_dst  = ip_packet.dstip

        # Action: forward out the correct port
        msg.actions.append(of.ofp_action_output(port=out_port))
        event.connection.send(msg)

        # Also forward the CURRENT packet (the one that triggered packet_in)
        msg2 = of.ofp_packet_out()
        msg2.data = event.ofp
        msg2.actions.append(of.ofp_action_output(port=out_port))
        event.connection.send(msg2)

    # ── Install a DENY (drop) flow rule ────────────────────────────────────
    def _install_deny_rule(self, event, ip_packet):
        msg = of.ofp_flow_mod()
        msg.priority     = 200                        # highest priority → deny wins
        msg.idle_timeout = 60
        msg.hard_timeout = 300

        # Match: packets from this blocked source IP
        msg.match.dl_type = 0x0800
        msg.match.nw_src  = ip_packet.srcip

        # NO actions → packet is silently dropped
        event.connection.send(msg)
        log.warning("[DENY RULE INSTALLED] Dropping all future packets from %s", ip_packet.srcip)

    # ── Forward non-IP packets (ARP etc.) ──────────────────────────────────
    def _forward_packet(self, event, packet):
        dst_mac  = packet.dst
        out_port = mac_to_port[event.dpid].get(dst_mac, of.OFPP_FLOOD)

        msg = of.ofp_packet_out()
        msg.data = event.ofp
        msg.actions.append(of.ofp_action_output(port=out_port))
        event.connection.send(msg)


def launch():
    """POX calls this to start the component."""
    core.registerNew(AccessControlController)

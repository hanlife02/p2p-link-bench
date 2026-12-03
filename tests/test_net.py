import socket
import struct
import unittest

from bench.net import parse_ifconfig_text, parse_stun_mapped, parse_tailscale_status_json


SAMPLE_IFCONFIG = """lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1234%en0 prefixlen 64 secured scopeid 0xb
\tinet 192.0.2.10 netmask 0xffffff00 broadcast 192.0.2.255
\tinet6 2001:db8:a::1001 prefixlen 64 autoconf secured
\tinet6 2001:db8:a::9999 prefixlen 64 autoconf temporary
\tstatus: active
utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1400
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffffffff
"""

SAMPLE_NETSTAT = """Routing tables
Internet:
Destination        Gateway            Flags               Netif Expire
default            192.0.2.1          UGScg                 en0
default            link#20            UCSIg               utun7
"""


class TestNetParsers(unittest.TestCase):
    def test_parse_ifconfig_text(self):
        info = parse_ifconfig_text(SAMPLE_IFCONFIG, SAMPLE_NETSTAT)
        self.assertIsNotNone(info)
        self.assertEqual(info["name"], "en0")
        self.assertEqual(info["ipv4"], "192.0.2.10")
        self.assertEqual(info["ipv6_secured"], "2001:db8:a::1001")
        self.assertEqual(info["ipv6_temp"], "2001:db8:a::9999")
        self.assertEqual(info["gateway_v4"], "192.0.2.1")

    def test_parse_stun_mapped_xor_and_plain(self):
        txid = b"\x01" * 12
        # XOR-MAPPED-ADDRESS (0x0020) for 198.51.100.20:45678
        xport = 45678 ^ 0x2112
        xip = struct.unpack("!I", socket.inet_aton("198.51.100.20"))[0] ^ 0x2112A442
        attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, xport, xip)
        pkt = struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + txid + attr
        ip, port = parse_stun_mapped(pkt)
        self.assertEqual(ip, "198.51.100.20")
        self.assertEqual(port, 45678)

    def test_parse_tailscale_status_json(self):
        sample = {
            "Self": {"HostName": "local-mac", "DNSName": "local-mac.ts.net.", "TailscaleIPs": ["100.64.0.1"]},
            "Peer": {
                "p1": {
                    "HostName": "remote-box",
                    "DNSName": "remote-mac.ts.net.",
                    "TailscaleIPs": ["100.64.0.2", "fd7a:115c:a1e0::2"],
                    "Online": True,
                    "CurAddr": "",
                    "Relay": "hkg",
                }
            },
        }
        st = parse_tailscale_status_json(sample, peer_hint="remote-mac")
        self.assertTrue(st["available"])
        self.assertEqual(st["peer"]["ipv4"], "100.64.0.2")
        self.assertEqual(st["peer"]["mode"], "DERP (hkg)")

        st_by_ip = parse_tailscale_status_json(sample, peer_ip="100.64.0.2")
        self.assertEqual(st_by_ip["peer"]["host_name"], "remote-box")


if __name__ == "__main__":
    unittest.main()

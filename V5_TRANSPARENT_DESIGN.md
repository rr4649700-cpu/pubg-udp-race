# UDP Race V5 — raw transparent ingress design

## Branch and scope

- Branch: `feature/udp-race-v5-raw-transparent`, based on the successful V4 commit.
- Router: MikroTik hEX S / RouterOS 7.25.3 / ARM32.
- Container: existing `busybox-test`, `veth-test`, `br-container`; container IP `172.31.255.2`, router bridge IP `172.31.255.1`.
- iPad only: `172.16.0.254`, entering on `ether5`.
- WANs: Dish via `radwan`; iPhone LTE via `lte1`.
- Home LAN `192.168.52.0/24` stays outside the race engine.
- No VPS, relay, external host, or changes to main.
- No RouterOS live changes are part of this branch.

## Why V4 cannot be extended by changing only the target

V4 receives ordinary UDP on a local listener and has one fixed target IP:port. A redirected datagram can lose the original destination unless the interception layer explicitly preserves it. PUBG may use multiple changing UDP endpoints, so V5 must retain the original destination IP:port per datagram/flow.

## Candidate transparent ingress

Use RouterOS mangle `prerouting` with `action=route` and `route-dst=172.31.255.2` for UDP packets from `172.16.0.254` arriving on `ether5`. RouterOS documents this action as forcing the packet to a gateway IP while ignoring the normal route decision. Unlike dst-nat, this should preserve the original IPv4/UDP destination in the packet.

The container process uses an `AF_PACKET/SOCK_RAW` socket on its veth to inspect Ethernet frames before normal IP delivery. It parses:
- original iPad source IPv4 + UDP source port;
- original game-server destination IPv4 + UDP destination port;
- UDP payload and IPv4 metadata.

This avoids relying on `SO_ORIGINAL_DST`, which would be unreliable if the NAT happened on RouterOS rather than in the container namespace.

## Direct dual-WAN copies

For each unique client-to-server UDP flow, allocate one stable source port from each disjoint local range:
- Dish: `40001-40032`;
- iPhone LTE: `40033-40064`.

The process crafts two Ethernet/IPv4/UDP frames:
- source IP `172.31.255.2`, source port from Dish range;
- source IP `172.31.255.2`, source port from LTE range;
- destination IP:port copied from the original iPad datagram;
- Ethernet destination: router bridge MAC `20:6B:C4:E4:A6:98`.

RouterOS then steers those copies using the existing `UDP-RACE-DISH` and `UDP-RACE-IPHONE` mangle rules, but those rules currently match only source ports `40001` and `40002`. A later, separately reviewed RouterOS plan must expand them to `40001-40064` for Dish and `40065-40128` for LTE. Do not apply that change now.

The existing Dish masquerade is present. The LTE masquerade was INVALID only because `lte1` was disconnected; it must be rechecked after the iPhone is connected.

## Return path

Replies arrive at the container with destination port from one of the allocated path ranges. The process validates the remote source IP:port against the flow and path, deduplicates matching replies using a bounded heuristic, then crafts one Ethernet/IPv4/UDP frame back through the router:
- source IP:port = original remote server IP:port;
- destination IP:port = original iPad client IP:port;
- Ethernet destination = router bridge MAC.

This makes the iPad see the expected remote endpoint as the UDP source. The RouterOS route to the iPad remains the ordinary connected route; the reply-injection path must be packet-capture tested before PUBG use.

## Capability and safety gates

1. Probe whether the current `privileged=no` BusyBox container can open `AF_PACKET/SOCK_RAW` by running `udp_race_v5_raw --probe veth-test` inside it. This is read-only: it opens and closes a raw socket, reports the interface MAC/MTU and checks `ip_forward`. Do not assume the capability is available.
2. Verify IPv4 forwarding inside the container is disabled, so the intercepted original packet cannot loop back to RouterOS.
3. If raw sockets are denied, stop and review the security implications of `privileged=yes`; do not enable it automatically.
4. Verify RouterOS `action=route` sends a test packet to the container without changing its destination tuple.
5. Verify outgoing copies are steered to the correct WAN by source-port range.
6. Verify replies are NAT-returned to the container and the injected reply reaches only `172.16.0.254`.
7. Keep one-WAN fallback and a reversible disable path.
8. Test packet sizes, checksum validity, loss, reordering, flow expiry, and port exhaustion.
9. Only then perform a controlled PUBG test.

## Important limitations

- This is a candidate architecture, not yet a proven RouterOS/container implementation.
- V5 is IPv4-only initially. Fragmented IPv4 UDP, VLAN-tagged frames, ICMP error translation, and IPv6 require explicit handling or safe rejection.
- Source-port ranges require corresponding RouterOS mangle range matches; the current two single-port rules are insufficient for multiple simultaneous flows.
- Two WANs still expose two independent public NAT identities. The game server may reject one path or process the duplicate datagram twice.
- Payload-hash deduplication is heuristic, not game-protocol validation.
- Raw packet processing may impose significant CPU load on the hEX S; benchmark before live play.
- A successful compile or synthetic test does not prove PUBG compatibility or lower latency.

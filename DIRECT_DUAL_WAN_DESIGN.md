# Direct Dual-WAN UDP Race — Design Notes

## Non-negotiable constraints

- No VPS, cloud relay, proxy server, or other Internet-side intermediary.
- The game traffic belongs only to iPad `172.16.0.254` on `ether5`.
- Home LAN `192.168.52.0/24` remains on the normal Dish route.
- Existing PCC / Adaptive-PCC rules are out of scope and must not be rewritten.
- No RouterOS configuration is changed by this document or by build jobs.
- Work remains on `feature/session-aware-udp-race`; do not merge to `main` without approval.

## Direct topology

The container is attached to RouterOS through its veth. It does not own or see the physical WAN interfaces. It sends two UDP copies using two distinct local source ports. RouterOS policy routing then selects the WAN for each copy:

- source UDP port `45001` -> routing table `Dish` -> `radwan`
- source UDP port `45002` -> routing table `iphone` -> `lte1`

The two copies travel directly to the actual game endpoint. The engine accepts the first valid response and discards the later response. Replies must be associated with the correct outstanding client datagram; a late response must never be mistaken for a later packet.

## Critical protocol limitation: server-visible identity

With two independent ISPs and ordinary source NAT, the game server sees two public source addresses (and normally two UDP source ports/flows). It does **not** see one connection. A client-side race cannot hide this fact.

Making the server see one stable public source address while physically sending traffic over two independent Internet connections requires a common egress point or equivalent address-mobility/routing infrastructure. That is expressly excluded by the no-intermediary constraint.

Therefore this direct mode has two distinct goals:
1. Race the two direct paths and deliver the first acceptable response to the iPad.
2. Keep the game client unaware of which WAN won.

It cannot promise a single server-side 5-tuple. The game server may treat the two copies as separate flows, reject one path, rate-limit them, or process duplicate application datagrams twice. This must be tested before any PUBG use.

## Current source status

`udp_race_v2.c` is only a fixed-destination lab relay:
- one client and one outstanding request at a time;
- fixed target IP and UDP port;
- two local sockets with distinct source ports;
- first matching response wins;
- no transparent destination discovery;
- no multi-session state, packet identifiers, replay window, or game-protocol validation.

It is not suitable for live PUBG traffic. The old `udp_race.c` prototype binds to interface names, which is not applicable inside the RouterOS container because the container sees only its veth.

## Required engine work before deployment

1. Replace the single-outstanding-request loop with a nonblocking event loop supporting multiple concurrent client flows.
2. Key each flow by client address/port plus original destination address/port and protocol.
3. Give each client datagram a monotonically increasing local packet ID and track both WAN copies independently.
4. Validate each response against the expected remote endpoint and outstanding flow; forward at most one response to the client.
5. Expire state safely; discard late/duplicate replies without contaminating the next packet.
6. Handle ICMP errors, path-down events, partial send failures, socket exhaustion, and bounded memory.
7. Do not invent a fixed PUBG endpoint. The original destination must be preserved/discovered through a tested transparent-redirection mechanism, or the prototype must remain an explicitly configured lab tool.
8. Add unit/integration tests using two controlled UDP echo endpoints and simulated unequal delays, loss, reordering, and one-path failure.

## Acceptance gates

- Cross-compile succeeds with warnings treated as errors.
- Automated tests prove that the earliest valid response is forwarded exactly once.
- Tests prove that a late response from packet N cannot be forwarded as the response to packet N+1.
- Tests prove that Dish-only and LTE-only fallback work when the other path is unavailable.
- Packet capture confirms the actual WAN chosen for each source port.
- Packet capture also documents the two different public source identities visible at the remote test endpoint.
- Only after these gates pass should a separate, reviewed RouterOS change plan be presented. No router change is authorized by this document.

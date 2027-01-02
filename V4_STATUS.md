# UDP Race V4 — status

## Scope
Experimental fixed-target dual-path UDP relay for the existing RouterOS container topology. Development is isolated on feature/udp-race-v4-session. No RouterOS configuration, default-branch content, or existing PCC / Adaptive-PCC rules are changed.

## V4 changes
- Flow key: client IPv4 address + UDP source port (one configured remote target per process).
- Each flow retains one bound UDP socket/source port for Dish and one for LTE.
- Every client datagram is copied to both path sockets; the same pair is reused for the lifetime of that flow.
- Replies are accepted only from the configured remote IP:port and forwarded to the original client.
- Byte-identical response payloads are deduplicated by FNV-1a fingerprint for a 100 ms window.
- Idle flows expire after a configurable timeout; local source ports then enter a 30-second cooldown.
- Bounded table: 32 concurrent client flows; each WAN source-port pool needs at least 32 non-overlapping ports.

## Limitations / safety gates
- PUBG acceptance of two different public NAT identities is an unverified hypothesis, not a confirmed property.
- One fixed target IP:port per process; no original-destination discovery, multiple endpoints, IPv6, or application-level validation.
- Deduplication is heuristic: identical legitimate payloads within 100 ms may be suppressed; non-identical duplicate application replies may both pass.
- Duplicating client datagrams may cause the server to process each datagram twice. V4 does not parse PUBG encryption, sequence numbers, acknowledgements, or idempotency.
- Stable local ports do not guarantee stable public NAT mappings or a unified server-side session.
- The container sees its veth, not physical WAN interfaces. RouterOS must steer the two disjoint source-port ranges into the intended Dish and LTE tables.
- No RouterOS rules are installed. Existing PCC/Adaptive-PCC and non-iPad devices remain out of scope.
- CI success is not a live RouterOS or PUBG test.

## Validation sequence
1. Strict host compile with warnings as errors.
2. Local UDP integration test verifies two copies and stable source-port pair reuse.
3. Static ARM32 build.
4. Controlled endpoint test on the RouterOS container and packet captures proving actual WAN steering.
5. Only then review a reversible RouterOS rule plan limited to iPad 172.16.0.254 on ether5.
6. PUBG test only after prior gates pass, with a one-WAN fallback and monitoring for disconnects, duplicate behavior, RTT and loss.

Current state: source, integration test and CI workflow added to the V4 development branch. PUBG compatibility and on-device behavior remain unverified.

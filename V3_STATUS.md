# UDP Race V3 — implementation and validation status

## Build: PASS
- GitHub Actions run: https://github.com/rr4649700-cpu/pubg-udp-race/actions/runs/51546579975
- Run ID: 51546579975
- Commit: 716adf4dad1d1fadbfd26b8ff084ba11780e6eb3
- All build and artifact steps completed successfully with -Wall -Wextra -Werror.
- Artifact: udp-race-v3-arm32 (276,745 bytes ZIP; binary 581,080 bytes).
- Binary inspected: ELF32, little-endian ARM, EABI5, statically linked, soft-float; ARMv5TE baseline is compatible at instruction-set level with ARMv7.
- Artifact SHA-256: cc1eb308d0b4b9c1fca7b41aec3da23cd4155fa86cc4f207172cfed14627fc12
- Build success proves compilation and packaging only. It does not prove runtime behavior on RouterOS or PUBG compatibility.

## What V3 changes
- Concurrent transaction table (64 in-flight datagrams).
- Each client datagram gets two independent UDP sockets, one per WAN path.
- Every transaction uses a distinct local source port from two configurable pools.
- The first response from the exact configured target IP:port is forwarded once.
- Late responses remain isolated on that transaction's sockets until timeout.
- Source ports are held in a 30-second cooldown to reduce late-packet reuse.

## Required RouterOS steering
The engine requires two non-overlapping source-port ranges:
- Pool A -> Dish routing table -> radwan
- Pool B -> iphone routing table -> lte1

Example ranges for lab planning only: A 45001-45999, B 46001-46999.
These require separate RouterOS mangle/routing rules. No such rules have been installed by this project. Do not run V3 until a reviewed rule plan is approved and the iPhone WAN is online.

## Critical limitations — NOT PUBG READY
- The destination IP and port are fixed at process launch. There is no transparent interception or automatic original-destination discovery.
- The engine allocates a new pair of source ports for every datagram. This deliberately isolates individual transactions but does NOT preserve a stable UDP endpoint per game session. Many stateful UDP game protocols expect a stable client endpoint; V3 is therefore unsuitable for PUBG as currently designed.
- The engine only supports request/response traffic from one configured remote endpoint. It does not support unsolicited server datagrams, multiple remote endpoints, endpoint migration, or PUBG protocol validation.
- A response is considered acceptable only when its source IP and port equal the configured target. This is endpoint validation, not cryptographic or application-level validation.
- Generic UDP has no universal request/response identifier. Without understanding the game's encrypted protocol, the relay cannot reliably associate an arbitrary response with a particular duplicated datagram or safely suppress all duplicate responses.
- A game client must be deliberately redirected to the listener, and replies must be returned with the original source identity. That interception/return path is NOT implemented or proven.
- Two direct ISP exits with ordinary NAT expose two public source identities to the game server. A client-only relay cannot make them appear as one public IP. Achieving one stable server-visible public IP across both WANs requires a common remote egress, a server-supported multipath protocol, or equivalent infrastructure outside this router.
- The 64-slot table and finite port pools can drop traffic under load. Port reuse is delayed by 30 seconds, but exceptionally late packets can still arrive after reuse.
- No PUBG use and no RouterOS changes are authorized by this artifact.

## Deployment gate
V3 is a compiled laboratory prototype only. Do not install it for PUBG. A PUBG-capable design must first resolve stable per-flow identity, original destination discovery, bidirectional source preservation, application-level duplicate handling, and the single-public-IP requirement. Under the stated no-intermediary constraint, the single-public-IP requirement is not achievable with ordinary direct dual-WAN NAT.

# UDP Race V3 — implementation status

## What V3 changes
- Concurrent transaction table (64 in-flight datagrams).
- Each client datagram gets two independent UDP sockets, one per WAN path.
- Every transaction uses a distinct local source port from two configurable pools.
- The first response from the exact configured target IP:port is forwarded once.
- Late responses remain isolated on that transaction's sockets until timeout.
- Source ports are held in a 30-second cooldown to reduce late-packet reuse.

## Required RouterOS steering
The engine no longer uses only fixed source ports 45001 and 45002. It requires two non-overlapping source-port ranges:
- Pool A -> Dish routing table -> radwan
- Pool B -> iphone routing table -> lte1

Example ranges for lab planning only: A 45001-45999, B 46001-46999.
These require separate RouterOS mangle/routing rules. No such rules have been installed by this project. Do not run V3 until a reviewed rule plan is approved and the iPhone WAN is online.

## Important limitations
- The destination IP and port are fixed at process launch. There is no transparent interception or automatic original-destination discovery.
- The engine is a UDP request/response relay. It does not support unsolicited server datagrams, multiple remote endpoints, endpoint migration, or PUBG protocol validation.
- A response is considered acceptable only when its source IP and port equal the configured target. This is endpoint validation, not cryptographic or application-level validation.
- It cannot make two direct ISP paths appear as one public IP to the game server. Ordinary NAT exposes the public identity of each ISP.
- A game client must be deliberately redirected to the listener, and replies must be returned with the original source identity. That interception/return path is NOT implemented or proven.
- The 64-slot table and finite port pools can drop traffic under load. Port reuse is delayed by 30 seconds, but exceptionally late packets can still arrive after reuse.
- No PUBG use and no RouterOS changes are authorized by this artifact.

## Build status
The ARM32 workflow is configured to build this source on pushes to the feature branch. A source commit is not proof of a successful build; check the matching GitHub Actions run and artifact before installation.

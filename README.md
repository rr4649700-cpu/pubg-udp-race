# PUBG UDP RACE — V6.0 FINAL

**Release class:** maintenance / production cleanup.  
**Gameplay behavior:** unchanged from V5 PRO V2.1.  
**No VPS, relay, extra device, path selection, PCC, QoS, or RouterOS routing redesign.**

## 1. Hardware and deployment profile

Validated target profile supplied with the V2.1 production report:

- MikroTik hEX S, RouterOS 7.25.3, ARM32.
- Existing RouterOS container: `busybox-test`, image `arm32v5/busybox:1-uclibc`, `privileged=no`.
- Container interface: `veth-test`; container address `172.31.255.2/30`; bridge `br-container` at `172.31.255.1/30`.
- iPad: `172.16.0.254`.
- Dish source-port pool: `40001–40128`.
- LTE source-port pool: `40129–40256`.
- `/proc/sys/net/ipv4/ip_forward` must be `0`.

The binary uses Linux `AF_PACKET/SOCK_RAW` on the container veth. It does not open the physical WAN interfaces. RouterOS mangle/routing/NAT steer the two source-port ranges through their existing WANs.

## 2. Architecture and packet flow

1. An eligible UDP packet from the iPad reaches `veth-test`.
2. The engine creates or finds a flow and transmits two copies, one using a Dish-range source port and one using an LTE-range source port.
3. RouterOS classifies those source-port ranges using the existing mangle/routing configuration.
4. Replies arriving for either allocated port are mapped back to the original client flow.
5. A reply is forwarded to the iPad immediately unless it is an identical cross-path payload observed within the configured deduplication window.
6. Same-path repeats are passed; the engine does not wait for the other WAN and does not lock a flow to a winning path.

Default runtime profile used in production: idle expiry 90000 ms, dedup window 10 ms, maximum receive batch 128, 128 flow slots.

## 3. Telemetry discovery: different content across paths

In the reported smooth match, `RACE_TOTAL matched=228` against approximately one million transmitted packets (about 0.023%). Important: `observe_race()` uses a 1000 ms observation window, while duplicate suppression uses the configured 10 ms `dedup_window_ms`. Therefore 228 is the count of identical cross-path payload matches within up to one second; it is **not** the count of packets actually suppressed by the 10 ms deduplication rule. The reported `dup=20` is the relevant observed suppression count for that match.

The server may see distinct public source IPs and source ports after NAT and maintain distinct per-source transport/game state. Consequently, replies over Dish and LTE can contain different payloads rather than byte-identical copies. This is a telemetry-supported interpretation, not direct evidence from PUBG server internals. Neither `RACE_TOTAL` nor `dup` measures all useful packets delivered by either path.

Therefore, in direct/no-VPS mode, the engine behaves predominantly as a dual-delivery engine. The client-side transport/game stack receives both paths' replies; these counters alone do not prove how PUBG/KCP reconciles every distinct payload. First-arrival duplicate suppression applies only when the same payload is observed across paths inside the configured 10 ms window.

## 4. V6.0 changes

- Corrected two diagnostic format strings that emitted the literal characters `\\n` instead of a line break: per-flow statistics and `RACE_TOTAL`.
- Added this documentation.
- No packet parsing, forwarding, deduplication, port allocation, timing, flow, or routing behavior change is intended.

## 5. Build and self-test

The GitHub Actions workflow performs:

- Strict host build with `-std=c11 -O2 -Wall -Wextra -Werror`.
- Host `--selftest`.
- Static ARM32 build using `arm-linux-gnueabi-gcc`.
- ELF architecture inspection and artifact upload.

Before deployment, verify the workflow run is successful and download the ARM32 artifact. Do not replace the production binary with an unverified build.

## 6. Runtime interface

Command-line form:

```sh
./udp-race-v6.0-final-arm32 IFACE CONTAINER_IP IPAD_IP A_FIRST A_LAST B_FIRST B_LAST [IDLE_MS [DEDUP_MS [MAX_RX_BATCH]]]
```

Production-profile invocation:

```sh
chmod +x ./udp-race-v6.0-final-arm32
./udp-race-v6.0-final-arm32 --selftest
./udp-race-v6.0-final-arm32 --probe veth-test
./udp-race-v6.0-final-arm32 veth-test 172.31.255.2 172.16.0.254 40001 40128 40129 40256 90000 10 128
```

Run only one UDP Race process on the interface. Stop V2.1 before starting V6.0. Keep `ip_forward=0`. No RouterOS mangle, route, NAT, IP, bridge, interface, or privilege changes are required.

## 7. Reading the logs

- `FLOW_NEW`: a new client/server UDP flow and its allocated Dish/LTE source ports.
- `FLOW_EXPIRE`: complete per-flow counters emitted when the idle timeout expires the flow.
- `FLOW_END`: per-flow counters for flows still active when the process stops.
- `AGGREGATES`: totals for expired flows only. Active flows printed as `FLOW_END` are not folded into these aggregates.
- `RACE_TOTAL`: cross-path matching observations and which path's matching payload arrived first. This is not a count of every packet delivered.
- `delta_p50/p95`: upper-bound bucket estimates from the 16-bin histogram, not exact percentile measurements.
- `same_path_pass`: same-path repeated payloads that were deliberately passed rather than deduplicated.
- `PROC_US`: sampled internal processing intervals for selected completed packet paths; not end-to-end network latency.
- `CPU_BUSY_PCT`: an internal poll-cycle estimate. It is not whole-container or whole-router CPU utilization.
- `STOP`: packet socket drops, transmit errors, parser/drop counters, and receive-batch observations.

A zero `packet_socket_drops` and zero `tx_errors` are desirable. `max_rx_batch_seen` should not exceed the configured batch limit. Interpret all counters with the match duration and the number of flows that expired.

## 8. RouterOS start-after-reboot notes

Starting a RouterOS container is not the same as starting the UDP Race executable inside it. The executable must be configured as the container command/entrypoint, using its actual in-container path and the production arguments.

After that command is configured and tested manually, RouterOS Scheduler can start the existing container on boot:

```routeros
/system scheduler
add name=udp-race-container-start start-time=startup on-event="/container start [find where name=\\"busybox-test\\"]" policy=read,write,policy,test
```

This scheduler entry only starts the container. It does not inject a command into an already-running BusyBox shell. Do not add it until the container command/entrypoint has been verified to launch exactly one UDP Race process and to remain running. If the existing container is intentionally managed manually, leave auto-start disabled.

## 9. Known limits

- Direct mode cannot unify the two public source identities seen by the game server.
- The engine cannot reduce physical Libya-to-Europe propagation delay.
- No latency, jitter, or gameplay improvement is claimed for V6.0.
- Do not increase deduplication beyond 10 ms based on the supplied production observations.
- Do not increase flow slots or receive batch without new evidence.
- No payload similarity matching, DSCP/QoS, PCC, path locking, or same-path deduplication is introduced.


V6.0 release branch: `feature/udp-race-v6.0-final`.

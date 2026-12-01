# Managed firewall lifecycle

With `enabled=1` and `handle_fw=1`, protected original-direction dispatch uses
NFQUEUE without `bypass`.
If a queue listener is missing, the kernel drops protected packets instead of
forwarding unmodified HTTP. Queue overflow also fails closed.

`restart` and configuration `reload` install the conservative firewall path
before stopping the previous daemon and retain dispatch while starting the new
one. A failed restart does not intentionally remove protection. Brief stalls,
TCP retries, or reconnects are expected; established HTTP sessions whose parser
state was lost may require reconnecting. This also applies during procd crash
respawn. Startup protection begins when the managed rules are installed, not
before init runs during boot. Manual firewall deletion/flush is outside this
guarantee.

Restart waits up to three seconds for the captured old daemon PIDs to exit;
if an old owner remains it returns an error without starting a competing core.
Queue binding additionally retries only transient `EBUSY` (40 pauses of 50 ms
per queue). Linux can report `EPERM` for a queue owned by another netlink port;
this is treated as busy only when `/proc/net/netfilter/nfnetlink_queue`
corroborates an existing listener. Other permission errors are not retried.
Ruleset generation and loading use a private temporary file per
invocation; only a successfully loaded file is atomically published at the
runtime path. Failed setup is also returned through rc.common's
`service_started` hook, rather than being hidden by its procd wrapper.

An explicit `/etc/init.d/ua2f-rs stop`, `enabled=0`, package removal, or
`handle_fw=0` intentionally removes managed dispatch and restores fw4 policy.
It does **not** promise UA rewriting while intentionally stopped. With
`handle_fw=0`, administrators own fail-closed rules and service ordering.
SSH port 22 and configured interface/private/HTTPS exemptions remain exempt.
HTTPS bypass is overridden whenever TTL, IPID, TCP timestamp, or SYN-window
rewriting is requested, or desync reorder includes port 443. TC attachment
never restores that bypass: TCX links disappear on a core crash and procd does
not rerun init during respawn. UA-only HTTPS bypass remains unchanged.

Reply-direction SYN-ACK dispatch is optional desync injection, not UA
protection; it uses queue `bypass` when no listener exists. TUN/LAN reply
interfaces and (when configured) private reply source addresses return before
that dispatch. IPv4 multicast/limited broadcast and IPv6 multicast are always
exempt from managed NFQUEUE/blocking and TC mutation, including with
`bypass_intranet=0`, so WAN DHCP/multicast control traffic does not depend on
the core. This is not a blanket exemption for router-originated unicast UDP:
DNS/NTP/WireGuard outer packets remain subject to configured L3 dispatch and
can stall during an outage. DHCP unicast renewals to non-exempt public servers
are likewise not covered by the broadcast/multicast exemption.

TTL/IPID need per-packet handling, so they disable flowtable offload, keep
classified non-HTTP TCP in NFQUEUE, and dispatch original-direction UDP too.
UDP/443 blocking precedes UDP dispatch. The extra queue path remains present
with eBPF enabled as a safe fallback; equal TTL/IPID values need no second
mutation. In UA-only mode this extra path is absent: inspected non-HTTP TCP,
HTTPS (when bypass is configured), and UDP retain selective offload eligibility.
eBPF attachment, software flowtable offload, and physical hardware PPE offload
are different mechanisms; x86 virtualization does not certify physical PPE.
On ImmortalWrt systems where `fw4` also installs `table bridge fw4`
(`chain flow_offload`), managed firewall setup removes the bridge
`flow add/offload` rule so `nf_conntrack_bridge` does not cause Linux 6.18
`__nf_queue()` to drop forwarded IPv6 packets on `br-lan`; explicit stop or
teardown restores `fw4` (including `table bridge fw4`) via `fw4 reload`.

NFQUEUE copies up to 65,531 bytes (the payload ceiling of a 16-bit netlink
attribute) into a 69,632-byte heap receive buffer per queue. Truncated copies
are detected using `NFQA_CAP_LEN` and declared IP length before parsing or
mutation, and dropped rather than accepted unmodified or reinjected as short
packets. IPv4/IPv6 packets larger than that ceiling, including maximum-size
UDP datagrams and IPv6 jumbograms, therefore fail closed on protected queues;
the extra memory over the previous receive buffer is 52 KiB per queue.

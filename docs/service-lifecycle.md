# Managed firewall lifecycle

With `enabled=1` and `handle_fw=1`, ua2f-rs uses NFQUEUE without `bypass`.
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

An explicit `/etc/init.d/ua2f-rs stop`, `enabled=0`, package removal, or
`handle_fw=0` intentionally removes managed dispatch and restores fw4 policy.
It does **not** promise UA rewriting while intentionally stopped. With
`handle_fw=0`, administrators own fail-closed rules and service ordering.
SSH port 22 and configured interface/private/HTTPS exemptions remain exempt.

TTL/IPID need per-packet handling, so they disable flowtable offload, keep
classified non-HTTP TCP in NFQUEUE, and dispatch original-direction UDP too.
UDP/443 blocking precedes UDP dispatch. The extra queue path remains present
with eBPF enabled as a safe fallback; equal TTL/IPID values need no second
mutation. In UA-only mode this extra path is absent: inspected non-HTTP TCP,
HTTPS (when bypass is configured), and UDP retain selective offload eligibility.
eBPF attachment, software flowtable offload, and physical hardware PPE offload
are different mechanisms; x86 virtualization does not certify physical PPE.

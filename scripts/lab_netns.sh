#!/usr/bin/env bash
set -euo pipefail

case "${1:-up}" in
  up)
    ip netns add ns_client
    ip netns add ns_router
    ip netns add ns_server

    # 创建两对 veth：client <-> router (LAN) 与 router <-> server (WAN)
    ip link add c-eth0 type veth peer name lan0
    ip link add wan0 type veth peer name s-eth0

    ip link set c-eth0 netns ns_client
    ip link set lan0 netns ns_router
    ip link set wan0 netns ns_router
    ip link set s-eth0 netns ns_server

    # 配置 ns_client
    ip -n ns_client link set lo up
    ip -n ns_client addr add 10.10.1.2/24 dev c-eth0
    ip -n ns_client link set c-eth0 up
    ip -n ns_client route add default via 10.10.1.1

    # 配置 ns_router（开启转发并关闭虚拟网卡校验和卸载，暴露真实校验和错误）
    ip -n ns_router link set lo up
    ip -n ns_router addr add 10.10.1.1/24 dev lan0
    ip -n ns_router addr add 10.10.2.1/24 dev wan0
    ip -n ns_router link set lan0 up
    ip -n ns_router link set wan0 up
    ip netns exec ns_router sysctl -w net.ipv4.ip_forward=1 >/dev/null
    ip netns exec ns_router ethtool -K lan0 tx off rx off >/dev/null 2>&1 || true
    ip netns exec ns_router ethtool -K wan0 tx off rx off >/dev/null 2>&1 || true

    # 配置 ns_server
    ip -n ns_server link set lo up
    ip -n ns_server addr add 10.10.2.2/24 dev s-eth0
    ip -n ns_server link set s-eth0 up
    ip -n ns_server route add default via 10.10.2.1
    ip netns exec ns_server ethtool -K s-eth0 tx off rx off >/dev/null 2>&1 || true

    echo "[OK] 3-netns lab is up: client(10.10.1.2) <-> router <-> server(10.10.2.2)"
    ;;
  down)
    for ns in ns_client ns_router ns_server; do
      ip netns del "$ns" 2>/dev/null || true
    done
    echo "[OK] 3-netns lab cleaned up."
    ;;
  *)
    echo "Usage: $0 {up|down}"
    exit 1
    ;;
esac

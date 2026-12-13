#!/usr/bin/env bash
# Functional check for --bind-vrf (dnsmasq-rs extension): DHCP and DNS served
# through interfaces enslaved to a Linux VRF, without the host-wide
# *_l3mdev_accept sysctls. Runs entirely in throwaway network namespaces
# (every name starts with cgtr-test-), so the host's own networking is never
# touched; all namespaces are deleted on exit.
#
#   sudo functional/vrf-bind-netns.sh [path/to/dnsmasq-rs]   (default target/debug/dnsmasq-rs)
#
# Needs root, iproute2 with VRF support, dig and busybox udhcpc. Exit 0 = all
# checks passed, 1 = a check failed, 77 = skipped (not root / tool missing).
#
# Topology: namespace S holds VRF cgtr-test-k1 (table 1001) with two bridges,
# cgtr-test-br1 (10.240.1.1/24) and cgtr-test-br2 (10.240.2.1/24); each bridge
# has a veth to its own client namespace C1/C2.
set -uo pipefail

BIN="$(realpath "${1:-target/debug/dnsmasq-rs}")"
[[ $EUID -eq 0 ]] || { echo "SKIP: needs root" >&2; exit 77; }
for t in ip dig busybox; do
  command -v "$t" >/dev/null || { echo "SKIP: $t missing" >&2; exit 77; }
done
[[ -x "$BIN" ]] || { echo "binary not found: $BIN" >&2; exit 2; }

S=cgtr-test-vrf-s
C1=cgtr-test-vrf-c1
C2=cgtr-test-vrf-c2
WORK="$(mktemp -d)"
chmod 755 "$WORK"
PIDS=()
FAIL=0

cleanup() {
  stop_all
  for n in "$S" "$C1" "$C2"; do ip netns del "$n" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

for n in "$S" "$C1" "$C2"; do ip netns add "$n"; done
in_s() { ip netns exec "$S" "$@"; }
in_s ip link set lo up
in_s ip link add cgtr-test-k1 type vrf table 1001
in_s ip link set cgtr-test-k1 up
for i in 1 2; do
  c=$C1; [[ $i == 2 ]] && c=$C2
  in_s ip link add "cgtr-test-br$i" type bridge
  in_s ip link set "cgtr-test-br$i" master cgtr-test-k1
  in_s ip addr add "10.240.$i.1/24" dev "cgtr-test-br$i"
  in_s ip link set "cgtr-test-br$i" up
  in_s ip link add "cgtr-test-v${i}s" type veth peer name "cgtr-test-v${i}c" netns "$c"
  in_s ip link set "cgtr-test-v${i}s" master "cgtr-test-br$i" up
  ip netns exec "$c" ip link set lo up
  ip netns exec "$c" ip addr add "10.240.$i.2/24" dev "cgtr-test-v${i}c"
  ip netns exec "$c" ip link set "cgtr-test-v${i}c" up
done
# the kernel must not be accepting VRF traffic on unbound sockets
for k in udp_l3mdev_accept tcp_l3mdev_accept; do
  v=$(in_s sysctl -n "net.ipv4.$k")
  [[ $v == 0 ]] || { echo "unexpected net.ipv4.$k=$v in the namespace" >&2; exit 2; }
done

# conf <name> <bridge index> [extra lines...]: a cogitator-like NAT network
# config (names-only DNS: no-resolv and no server=).
conf() {
  local name=$1 i=$2; shift 2
  {
    echo "interface=cgtr-test-br$i"
    echo "except-interface=lo"
    echo "bind-interfaces"
    echo "no-hosts"
    echo "no-resolv"
    echo "dhcp-authoritative"
    echo "dhcp-range=10.240.$i.100,10.240.$i.150,12h"
    echo "domain=net$i.cgtr.internal"
    echo "local=/cgtr.internal/"
    echo "host-record=web.net$i.cgtr.internal,10.240.$i.50"
    echo "dhcp-leasefile=$WORK/$name.leases"
    printf '%s\n' "$@"
  } >"$WORK/$name.conf"
}

# start <name>: run dnsmasq-rs in S; returns 1 if it exited within 2 s.
start() {
  # not via in_s: a backgrounded function is a subshell, and $! would be
  # its pid instead of the daemon's
  ip netns exec "$S" "$BIN" --keep-in-foreground --conf-file="$WORK/$1.conf" >"$WORK/$1.log" 2>&1 &
  local pid=$!
  PIDS+=("$pid")
  sleep 2
  kill -0 "$pid" 2>/dev/null
}
stop_all() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  PIDS=()
  # belt and braces: nothing may outlive a phase inside the namespace
  ip netns pids "$S" 2>/dev/null | xargs -r kill -9 2>/dev/null
}

# dns <client ns> <server> <name>: prints "<status> <first A answer>"
dns() {
  local out
  out=$(ip netns exec "$1" dig +time=2 +tries=1 +noall +comments +answer "@$2" "$3" A 2>&1)
  local status
  status=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out" | head -1)
  [[ -n $status ]] || status=TIMEOUT
  echo "$status $(awk '$4 == "A" {print $5; exit}' <<<"$out")"
}

# lease <client ns> <iface>: prints the offered address, or nothing
lease() {
  ip netns exec "$1" busybox udhcpc -i "$2" -f -q -n -t 3 -T 1 -s /bin/true 2>&1 \
    | sed -n 's/.*lease of \([0-9.]*\) obtained.*/\1/p' | head -1
}

in_range() { # in_range <ip> <subnet index>
  [[ $1 =~ ^10\.240\.$2\.([0-9]+)$ ]] && (( BASH_REMATCH[1] >= 100 && BASH_REMATCH[1] <= 150 ))
}

echo "== 1. without bind-vrf: nothing is answered through the VRF"
# --bind-interfaces: the gateway address is local only in the VRF's table,
# so bind() itself fails.
conf plain 1
if start plain; then
  r=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal)
  [[ $r == TIMEOUT* ]] && pass "DNS not answered without bind-vrf ($r)" \
    || fail "DNS answered without bind-vrf ($r)"
else
  pass "--bind-interfaces daemon cannot bind without bind-vrf: $(tail -1 "$WORK/plain.log")"
fi
stop_all
# Wildcard mode: the daemon starts, but its unbound 0.0.0.0:53 socket never
# sees VRF traffic. Its DHCP socket is bound to cgtr-test-br1 (the single
# --interface, upstream's whichdevice()), which does receive the VRF slave's
# traffic: recorded as information, not required.
conf wildplain 1
sed -i '/^bind-interfaces$/d' "$WORK/wildplain.conf"
if start wildplain; then
  r=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal)
  [[ $r == TIMEOUT* ]] && pass "wildcard DNS not answered without bind-vrf ($r)" \
    || fail "wildcard DNS answered without bind-vrf ($r)"
  l=$(lease "$C1" cgtr-test-v1c)
  echo "INFO: DHCP without bind-vrf (socket bound to the bridge): lease '${l:-none}'"
else
  fail "wildcard daemon without bind-vrf did not start: $(tail -1 "$WORK/wildplain.log")"
fi
stop_all

echo "== 2. bind-vrf: DNS (names only) and DHCP through the VRF"
conf vrf 1 "bind-vrf=cgtr-test-k1"
if start vrf; then
  r=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal)
  [[ $r == "NOERROR 10.240.1.50" ]] && pass "local name answered ($r)" || fail "local name: $r"
  r=$(dns "$C1" 10.240.1.1 nothing.net1.cgtr.internal)
  [[ $r == NXDOMAIN* ]] && pass "unknown name in the local zone: $r" || fail "unknown local name: $r"
  r=$(dns "$C1" 10.240.1.1 example.com)
  [[ $r == "REFUSED " ]] && pass "outside name not forwarded: $r" \
    || fail "outside name: $r (want REFUSED)"
  l=$(lease "$C1" cgtr-test-v1c)
  in_range "$l" 1 && pass "DHCP lease $l" || fail "DHCP lease '${l:-none}'"
else
  fail "daemon with bind-vrf did not start: $(tail -3 "$WORK/vrf.log")"
fi
stop_all

echo "== 3. bind-vrf with an unknown device: refuses to start"
conf nodev 1 "bind-vrf=cgtr-test-nodev"
if start nodev; then fail "started with an unknown bind-vrf device"
else pass "refused: $(tail -1 "$WORK/nodev.log")"; fi
stop_all

echo "== 4. two networks in one VRF, one daemon each: every client gets its own network's lease"
conf n1 1 "bind-vrf=cgtr-test-k1"
conf n2 2 "bind-vrf=cgtr-test-k1"
if start n1 && start n2; then
  ok=1
  for _ in 1 2 3 4 5; do
    l1=$(lease "$C1" cgtr-test-v1c); l2=$(lease "$C2" cgtr-test-v2c)
    in_range "$l1" 1 && in_range "$l2" 2 || { ok=0; echo "  got '$l1' / '$l2'"; }
  done
  [[ $ok == 1 ]] && pass "5 x 2 leases, each from its own network" || fail "leases crossed networks"
  r1=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal); r2=$(dns "$C2" 10.240.2.1 web.net2.cgtr.internal)
  [[ $r1 == "NOERROR 10.240.1.50" && $r2 == "NOERROR 10.240.2.50" ]] && pass "DNS on both ($r1 / $r2)" \
    || fail "DNS on both: $r1 / $r2"
else
  fail "two daemons in one VRF did not both start: $(tail -n 2 "$WORK/n1.log" "$WORK/n2.log")"
fi
stop_all

echo "== 5. bind-vrf without --interface: wildcard DNS and DHCP bound to the VRF"
{
  echo "no-hosts"; echo "no-resolv"; echo "dhcp-authoritative"
  echo "dhcp-range=10.240.1.100,10.240.1.150,12h"
  echo "local=/cgtr.internal/"; echo "host-record=web.net1.cgtr.internal,10.240.1.50"
  echo "dhcp-leasefile=$WORK/wild.leases"; echo "bind-vrf=cgtr-test-k1"
} >"$WORK/wild.conf"
if start wild; then
  r=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal)
  [[ $r == "NOERROR 10.240.1.50" ]] && pass "wildcard DNS through the VRF ($r)" || fail "wildcard DNS: $r"
  l=$(lease "$C1" cgtr-test-v1c)
  in_range "$l" 1 && pass "DHCP lease $l (socket bound to the VRF)" || fail "DHCP lease '${l:-none}'"
else
  fail "wildcard daemon with bind-vrf did not start: $(tail -3 "$WORK/wild.log")"
fi
stop_all

echo "== 6. bind-vrf with listen-address=<VRF address> and interface=: DHCP binds the address in the VRF"
conf la 1 "listen-address=10.240.1.1" "bind-vrf=cgtr-test-k1"
if start la; then
  r=$(dns "$C1" 10.240.1.1 web.net1.cgtr.internal)
  [[ $r == "NOERROR 10.240.1.50" ]] && pass "DNS on the listen-address ($r)" || fail "DNS on the listen-address: $r"
  sk=$(in_s ss -Hulpn 'sport = :67')
  [[ $sk == *"10.240.1.1%cgtr-test-br1:67"* ]] && pass "DHCP socket bound to 10.240.1.1 on cgtr-test-br1" \
    || fail "DHCP socket: $sk"
  # Not required: dnsmasq-rs binds the DHCP socket to the first IPv4
  # listen-address (upstream always binds INADDR_ANY, dhcp.c make_fd), and a
  # socket bound to a unicast address never sees the clients' broadcasts.
  # That fails without a VRF too, with or without bind-vrf.
  l=$(lease "$C1" cgtr-test-v1c)
  echo "INFO: DHCP lease with listen-address: '${l:-none}' (pre-existing listen-address limitation, see above)"
else
  fail "daemon with listen-address in the VRF did not start: $(grep -v " INFO " "$WORK/la.log" | tail -n 2)"
fi
stop_all

[[ $FAIL == 0 ]] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
exit "$FAIL"

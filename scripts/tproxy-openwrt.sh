#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# OpenWrt transparent proxy manager (TPROXY + policy-routed TUN).
# Pure BusyBox POSIX sh; zero xt_iprange / GNU dependency; Fail-Open by design.
#
# Supported MODE values in tproxy.conf:
#   tproxy      Kernel xt_TPROXY (default, zero virtual NIC copy, lowest CPU/RAM)
#   tun-system  Policy-routed TUN (prismray0, system stack, identical .1-.99 top CIDR bypass)
#   tun-gvisor  Policy-routed TUN (prismray0, gVisor userspace stack)
#   tun-mixed   Policy-routed TUN (prismray0, mixed system TCP + gVisor UDP stack)
#
# Subcommands:
#   backup         Back up pristine /etc/config/{firewall,dhcp,network,mtkhnat} & /etc/firewall.user
#   start          Verify sing-box listener/TUN, mount iptables + ip rule + per-source NAT DNS
#   stop           Idempotently clear chains, policy route, and NAT DNS rules (Fail-Open)
#   reload         Cleanly re-apply rules after tproxy.conf changes
#   fw-reload      Safe /etc/firewall.user hook (re-mounts if enabled & ready, else Fail-Open stop)
#   hwnat-off      Back up & disable closed-source mtkhnat hardware offload
#   hwnat-restore  Restore mtkhnat hardware offload from backup (only when transparent proxy is off)
#   status         Emit single-line JSON matching backend RouterTProxyStatus

set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR="${PRISMRAY_INSTALL_DIR:-$SCRIPT_DIR}"
CONF_FILE="${PRISMRAY_TPROXY_CONF:-${INSTALL_DIR}/tproxy.conf}"
BACKUP_DIR="${INSTALL_DIR}/backup"
STATE_FILE="${INSTALL_DIR}/data/tproxy.state"
DNSMASQ_DIR="/tmp/dnsmasq.d"
DNSMASQ_DROPIN="${DNSMASQ_DIR}/99-prismray-dns.conf"
FW_USER="/etc/firewall.user"
FW_MARKER="PRISMRAY_TPROXY_HOOK"
TUN_IFACE="prismray0"

# Safe defaults (overridden by tproxy.conf)
ENABLED="0"
MODE="tproxy"
LAN_IFACE="br-lan"
LAN_SUBNET="192.168.1.0/24"
BYPASS_START_IP="192.168.1.1"
BYPASS_END_IP="192.168.1.99"
BYPASS_SRC_CIDRS="192.168.1.0/26 192.168.1.64/27 192.168.1.96/30"
EXTRA_BYPASS_SRC=""
EXTRA_BYPASS_DST=""
TPROXY_LISTEN="127.0.0.1"
TPROXY_PORT="12345"
DNS_ENABLED="1"
DNS_LISTEN="0.0.0.0"
DNS_PORT="1053"
FWMARK="0x1"
OUTBOUND_MARK="0xff"
ROUTE_TABLE="100"
ROUTE_PREF="100"
DISABLE_HWNAT="1"
BLOCK_IPV6="0"
BUILTIN_TAILSCALE="0"
MEM_PROFILE="auto"
SERVER_GOMEMLIMIT=""
CORE_GOMEMLIMIT=""
GO_GC=""
CONF_HAS_BYPASS_START="0"
CONF_HAS_BYPASS_CIDRS="0"

strip_quotes() {
	val="$1"
	val="${val#\"}"
	val="${val%\"}"
	val="${val#\'}"
	val="${val%\'}"
	printf '%s' "$val"
}

load_conf() {
	[ -f "$CONF_FILE" ] || return 0
	while IFS= read -r line || [ -n "$line" ]; do
		case "$line" in
			""|\#*) continue ;;
		esac
		key="${line%%=*}"
		val="${line#*=}"
		key="$(printf '%s' "$key" | tr -d ' \t\r')"
		val="$(printf '%s' "$val" | tr -d '\r')"
		val="$(strip_quotes "$val")"
		case "$key" in
			ENABLED) ENABLED="$val" ;;
			MODE) [ -n "$val" ] && MODE="$val" ;;
			LAN_IFACE) [ -n "$val" ] && LAN_IFACE="$val" ;;
			LAN_SUBNET) [ -n "$val" ] && LAN_SUBNET="$val" ;;
			BYPASS_START_IP) BYPASS_START_IP="$val"; CONF_HAS_BYPASS_START="1" ;;
			BYPASS_END_IP) BYPASS_END_IP="$val" ;;
			BYPASS_SRC_CIDRS) BYPASS_SRC_CIDRS="$val"; CONF_HAS_BYPASS_CIDRS="1" ;;
			EXTRA_BYPASS_SRC) EXTRA_BYPASS_SRC="$val" ;;
			EXTRA_BYPASS_DST) EXTRA_BYPASS_DST="$val" ;;
			TPROXY_LISTEN) [ -n "$val" ] && TPROXY_LISTEN="$val" ;;
			TPROXY_PORT) [ -n "$val" ] && TPROXY_PORT="$val" ;;
			DNS_ENABLED) DNS_ENABLED="$val" ;;
			DNS_LISTEN) [ -n "$val" ] && DNS_LISTEN="$val" ;;
			DNS_PORT) [ -n "$val" ] && DNS_PORT="$val" ;;
			FWMARK) [ -n "$val" ] && FWMARK="$val" ;;
			OUTBOUND_MARK) [ -n "$val" ] && OUTBOUND_MARK="$val" ;;
			ROUTE_TABLE) [ -n "$val" ] && ROUTE_TABLE="$val" ;;
			ROUTE_PREF) [ -n "$val" ] && ROUTE_PREF="$val" ;;
			DISABLE_HWNAT) DISABLE_HWNAT="$val" ;;
			BLOCK_IPV6) BLOCK_IPV6="$val" ;;
			BUILTIN_TAILSCALE) BUILTIN_TAILSCALE="$val" ;;
			MEM_PROFILE) [ -n "$val" ] && MEM_PROFILE="$val" ;;
			SERVER_GOMEMLIMIT) SERVER_GOMEMLIMIT="$val" ;;
			CORE_GOMEMLIMIT) CORE_GOMEMLIMIT="$val" ;;
			GO_GC) GO_GC="$val" ;;
		esac
	done < "$CONF_FILE"

	if [ "$CONF_HAS_BYPASS_START" = "1" ] && [ -z "$BYPASS_START_IP" ] && [ -z "$BYPASS_END_IP" ] && [ "$CONF_HAS_BYPASS_CIDRS" = "0" ]; then
		BYPASS_SRC_CIDRS=""
	fi

	case "$MODE" in
		tproxy|tun-system|tun-gvisor|tun-mixed) ;;
		*) MODE="tproxy" ;;
	esac
	# Strictly validate numeric/hex marks before arithmetic evaluation to prevent shell eval injection.
	case "$FWMARK" in
		0x[0-9a-fA-F]*|0X[0-9a-fA-F]*)
			if printf '%s' "${FWMARK#??}" | grep -q '^[0-9a-fA-F][0-9a-fA-F]*$'; then
				FWMARK="$(printf '0x%x' "$((FWMARK))" 2>/dev/null || echo '0x1')"
			else
				FWMARK="0x1"
			fi
			;;
		[0-9]*)
			if printf '%s' "$FWMARK" | grep -q '^[0-9][0-9]*$'; then
				FWMARK="$(printf '0x%x' "$((FWMARK))" 2>/dev/null || echo '0x1')"
			else
				FWMARK="0x1"
			fi
			;;
		*) FWMARK="0x1" ;;
	esac
	case "$OUTBOUND_MARK" in
		0x[0-9a-fA-F]*|0X[0-9a-fA-F]*)
			if printf '%s' "${OUTBOUND_MARK#??}" | grep -q '^[0-9a-fA-F][0-9a-fA-F]*$'; then
				OUTBOUND_MARK="$(printf '0x%x' "$((OUTBOUND_MARK))" 2>/dev/null || echo '0xff')"
			else
				OUTBOUND_MARK="0xff"
			fi
			;;
		[0-9]*)
			if printf '%s' "$OUTBOUND_MARK" | grep -q '^[0-9][0-9]*$'; then
				OUTBOUND_MARK="$(printf '0x%x' "$((OUTBOUND_MARK))" 2>/dev/null || echo '0xff')"
			else
				OUTBOUND_MARK="0xff"
			fi
			;;
		*) OUTBOUND_MARK="0xff" ;;
	esac
}

port_listening_tcp() {
	port="$1"
	hex="$(printf '%04X' "$port" 2>/dev/null)" || return 1
	awk -v p=":$hex" 'NR>1 && $4=="0A" && length($2)>=5 && substr($2, length($2)-4)==p {found=1; exit} END {exit !found}' /proc/net/tcp 2>/dev/null && return 0
	awk -v p=":$hex" 'NR>1 && $4=="0A" && length($2)>=5 && substr($2, length($2)-4)==p {found=1; exit} END {exit !found}' /proc/net/tcp6 2>/dev/null && return 0
	return 1
}

port_listening_udp() {
	port="$1"
	hex="$(printf '%04X' "$port" 2>/dev/null)" || return 1
	awk -v p=":$hex" 'NR>1 && ($4=="07" || $4=="01") && length($2)>=5 && substr($2, length($2)-4)==p {found=1; exit} END {exit !found}' /proc/net/udp 2>/dev/null && return 0
	awk -v p=":$hex" 'NR>1 && ($4=="07" || $4=="01") && length($2)>=5 && substr($2, length($2)-4)==p {found=1; exit} END {exit !found}' /proc/net/udp6 2>/dev/null && return 0
	return 1
}

tun_iface_exists() {
	ip link show dev "$TUN_IFACE" >/dev/null 2>&1
}

wait_for_tproxy_port() {
	attempts="$1"
	i=0
	while [ "$i" -le "$attempts" ]; do
		if port_listening_tcp "$TPROXY_PORT"; then
			return 0
		fi
		[ "$i" -eq "$attempts" ] && break
		sleep 1
		i=$((i + 1))
	done
	return 1
}

wait_for_tun_iface() {
	attempts="$1"
	i=0
	while [ "$i" -le "$attempts" ]; do
		if tun_iface_exists; then
			return 0
		fi
		[ "$i" -eq "$attempts" ] && break
		sleep 1
		i=$((i + 1))
	done
	return 1
}

is_hwnat_present() {
	[ -f /etc/config/mtkhnat ] || [ -d /sys/kernel/debug/hnat ]
}

is_hwnat_enabled() {
	if command -v uci >/dev/null 2>&1 && [ -f /etc/config/mtkhnat ]; then
		val="$(uci -q get mtkhnat.global.enable 2>/dev/null || echo '0')"
		[ "$val" = "1" ] && return 0
		return 1
	fi
	return 1
}

backup_configs() {
	mkdir -p "$BACKUP_DIR"
	for cfg in firewall dhcp network mtkhnat; do
		if [ -f "/etc/config/${cfg}" ] && [ ! -f "${BACKUP_DIR}/${cfg}" ]; then
			cp -p "/etc/config/${cfg}" "${BACKUP_DIR}/${cfg}"
		fi
	done
	if [ -f "$FW_USER" ] && [ ! -f "${BACKUP_DIR}/firewall.user" ]; then
		cp -p "$FW_USER" "${BACKUP_DIR}/firewall.user"
	fi
}

hwnat_off() {
	backup_configs
	if command -v uci >/dev/null 2>&1 && [ -f /etc/config/mtkhnat ]; then
		uci set mtkhnat.global.enable='0'
		uci commit mtkhnat
	fi
	if [ -x /etc/init.d/mtkhnat ]; then
		/etc/init.d/mtkhnat restart >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/mtk-hwnat-post ]; then
		/etc/init.d/mtk-hwnat-post start >/dev/null 2>&1 || true
	fi
	if [ -e /sys/kernel/debug/hnat/hook_toggle ]; then
		echo 0 > /sys/kernel/debug/hnat/hook_toggle 2>/dev/null || true
	fi
}

hwnat_restore() {
	if [ -f "${BACKUP_DIR}/mtkhnat" ]; then
		cp -f "${BACKUP_DIR}/mtkhnat" /etc/config/mtkhnat
	elif command -v uci >/dev/null 2>&1 && [ -f /etc/config/mtkhnat ]; then
		uci set mtkhnat.global.enable='1'
		uci commit mtkhnat
	fi
	if [ -x /etc/init.d/mtkhnat ]; then
		/etc/init.d/mtkhnat restart >/dev/null 2>&1 || true
	fi
	if [ -x /etc/init.d/mtk-hwnat-post ]; then
		/etc/init.d/mtk-hwnat-post start >/dev/null 2>&1 || true
	fi
	if [ -e /sys/kernel/debug/hnat/hook_toggle ]; then
		echo 1 > /sys/kernel/debug/hnat/hook_toggle 2>/dev/null || true
	fi
}

install_fw_hook() {
	backup_configs
	hook_line="[ -x \"${INSTALL_DIR}/tproxy.sh\" ] && \"${INSTALL_DIR}/tproxy.sh\" fw-reload >/dev/null 2>&1 || true # ${FW_MARKER}"
	if [ ! -f "$FW_USER" ]; then
		printf '#!/bin/sh\n%s\n' "$hook_line" > "$FW_USER"
		return 0
	fi
	if ! grep -q "$FW_MARKER" "$FW_USER" 2>/dev/null; then
		printf '\n%s\n' "$hook_line" >> "$FW_USER"
	fi
}

remove_fw_hook() {
	[ -f "$FW_USER" ] || return 0
	if grep -q "$FW_MARKER" "$FW_USER" 2>/dev/null; then
		tmp="${FW_USER}.prismray.tmp"
		grep -v "$FW_MARKER" "$FW_USER" > "$tmp" || true
		mv -f "$tmp" "$FW_USER"
	fi
}

delete_prerouting_jumps() {
	while true; do
		rule="$(iptables -t mangle -S PREROUTING 2>/dev/null | grep -E ' -j (PRISMRAY_TPROXY|PRISMRAY_DIVERT)$' | head -n 1 || true)"
		[ -n "$rule" ] || break
		# shellcheck disable=SC2086
		iptables -t mangle -D ${rule#-A } 2>/dev/null || break
	done
}

delete_dns_redirect_rules() {
	while true; do
		rule="$(iptables -t nat -S PREROUTING 2>/dev/null | grep -E ' -j PRISMRAY_DNS$' | head -n 1 || true)"
		[ -n "$rule" ] || break
		# shellcheck disable=SC2086
		iptables -t nat -D ${rule#-A } 2>/dev/null || break
	done
	iptables -t nat -F PRISMRAY_DNS 2>/dev/null || true
	iptables -t nat -X PRISMRAY_DNS 2>/dev/null || true

	while true; do
		rule="$(iptables -t filter -S INPUT 2>/dev/null | grep -E ' -j PRISMRAY_DNS_IN$' | head -n 1 || true)"
		[ -n "$rule" ] || break
		# shellcheck disable=SC2086
		iptables -t filter -D ${rule#-A } 2>/dev/null || break
	done
	iptables -t filter -F PRISMRAY_DNS_IN 2>/dev/null || true
	iptables -t filter -X PRISMRAY_DNS_IN 2>/dev/null || true
}

delete_forward_jumps() {
	while true; do
		rule="$(iptables -t filter -S FORWARD 2>/dev/null | grep -E ' -j PRISMRAY_FORWARD$' | head -n 1 || true)"
		[ -n "$rule" ] || break
		# shellcheck disable=SC2086
		iptables -t filter -D ${rule#-A } 2>/dev/null || break
	done
	iptables -t filter -F PRISMRAY_FORWARD 2>/dev/null || true
	iptables -t filter -X PRISMRAY_FORWARD 2>/dev/null || true
}

resolve_mixed_port() {
	port=""
	if [ -f "${INSTALL_DIR}/settings.json" ]; then
		port="$(sed -n 's/.*"mixed_port"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' "${INSTALL_DIR}/settings.json" 2>/dev/null | head -n 1 || true)"
	fi
	case "$port" in
		''|*[!0-9]*) port="10808" ;;
	esac
	if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then
		port="10808"
	fi
	printf '%s\n' "$port"
}

clear_vpn_mixed_guard() {
	for ipt in iptables ip6tables; do
		command -v "$ipt" >/dev/null 2>&1 || continue
		while true; do
			rule="$("$ipt" -t filter -S INPUT 2>/dev/null | grep -E ' -j PRISMRAY_VPN_GUARD$' | head -n 1 || true)"
			[ -n "$rule" ] || break
			# shellcheck disable=SC2086
			"$ipt" -t filter -D ${rule#-A } 2>/dev/null || break
		done
		"$ipt" -t filter -F PRISMRAY_VPN_GUARD 2>/dev/null || true
		"$ipt" -t filter -X PRISMRAY_VPN_GUARD 2>/dev/null || true
	done
}

# Block passwordless LAN Mixed proxy (:10808) from Tailscale/ZeroTier virtual interfaces (IPv4 & IPv6),
# while preserving password-protected PrismRay Web UI (:2178) and local br-lan Mixed access.
sync_vpn_mixed_guard() {
	mixed_port="$(resolve_mixed_port)"
	clear_vpn_mixed_guard
	for ipt in iptables ip6tables; do
		command -v "$ipt" >/dev/null 2>&1 || continue
		"$ipt" -t filter -N PRISMRAY_VPN_GUARD 2>/dev/null || true
		"$ipt" -t filter -F PRISMRAY_VPN_GUARD
		for vpn_if in tailscale0 "zt+"; do
			"$ipt" -t filter -A PRISMRAY_VPN_GUARD -i "$vpn_if" -p tcp --dport "$mixed_port" -j DROP
			"$ipt" -t filter -A PRISMRAY_VPN_GUARD -i "$vpn_if" -p udp --dport "$mixed_port" -j DROP
			if [ "$DNS_ENABLED" = "1" ] && [ -n "$DNS_PORT" ] && [ "$DNS_PORT" != "53" ]; then
				"$ipt" -t filter -A PRISMRAY_VPN_GUARD -i "$vpn_if" -p tcp --dport "$DNS_PORT" -j DROP
				"$ipt" -t filter -A PRISMRAY_VPN_GUARD -i "$vpn_if" -p udp --dport "$DNS_PORT" -j DROP
			fi
		done
		"$ipt" -t filter -I INPUT 1 -j PRISMRAY_VPN_GUARD
	done
}

clear_policy_route() {
	mark="$1"
	tbl="$2"
	[ -n "$mark" ] && [ -n "$tbl" ] || return 0
	while ip rule del fwmark "$mark" lookup "$tbl" 2>/dev/null; do
		:
	done
	ip route flush table "$tbl" 2>/dev/null || true
}

protect_dhcp_oom() {
	for svc in dnsmasq odhcpd; do
		for pid in $(pidof "$svc" 2>/dev/null || true); do
			[ -w "/proc/${pid}/oom_score_adj" ] && printf '%s' '-500' > "/proc/${pid}/oom_score_adj" 2>/dev/null || true
		done
	done
}

remove_dnsmasq_dropin() {
	if [ -f "$DNSMASQ_DROPIN" ]; then
		rm -f "$DNSMASQ_DROPIN"
		if [ -x /etc/init.d/dnsmasq ]; then
			/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
			protect_dhcp_oom
		fi
	fi
}

wait_for_dns_port() {
	attempts="$1"
	i=0
	while [ "$i" -le "$attempts" ]; do
		if port_listening_udp "$DNS_PORT"; then
			return 0
		fi
		[ "$i" -eq "$attempts" ] && break
		sleep 1
		i=$((i + 1))
	done
	return 1
}

validate_dnsmasq_config() {
	command -v dnsmasq >/dev/null 2>&1 || return 0
	for main_conf in /var/etc/dnsmasq.conf.*; do
		[ -f "$main_conf" ] || continue
		dnsmasq --test -C "$main_conf" >/dev/null 2>&1 || return 1
		return 0
	done
	return 0
}

# Per-source NAT DNS redirection:
# Bypassed LAN IPs (.1-.99 / EXTRA_BYPASS_SRC) return untouched to stock dnsmasq / external DNS,
# while proxied LAN clients (.100+) transparently redirect UDP/TCP 53 to sing-box dns-in ($DNS_PORT).
# Stock dnsmasq is never rewritten or restarted (eliminates DHCP/DNS disruptions & bypass DNS pollution).
sync_dns_redirect() {
	# Clean up any legacy global dnsmasq drop-in left from older versions.
	remove_dnsmasq_dropin
	delete_dns_redirect_rules

	if [ "$DNS_ENABLED" != "1" ]; then
		protect_dhcp_oom
		return 0
	fi
	if ! wait_for_dns_port 4; then
		protect_dhcp_oom
		return 0
	fi

	iptables -t nat -N PRISMRAY_DNS 2>/dev/null || true
	iptables -t nat -F PRISMRAY_DNS

	# [TOP PRIORITY 1] Bypassed LAN sources (.1-.99 & custom) keep direct stock dnsmasq / client DNS.
	set -f
	for cidr in $BYPASS_SRC_CIDRS $EXTRA_BYPASS_SRC; do
		iptables -t nat -A PRISMRAY_DNS -s "$cidr" -j RETURN
	done
	set +f

	# [TOP PRIORITY 2] Bypass sing-box's own marked outbound packets.
	iptables -t nat -A PRISMRAY_DNS -m mark --mark "$OUTBOUND_MARK" -j RETURN

	# [TOP PRIORITY 3] Redirect non-bypassed LAN port-53 queries to local sing-box dns-in.
	iptables -t nat -A PRISMRAY_DNS -p udp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
	iptables -t nat -A PRISMRAY_DNS -p tcp --dport 53 -j REDIRECT --to-ports "$DNS_PORT"
	iptables -t nat -I PREROUTING 1 -i "$LAN_IFACE" -j PRISMRAY_DNS

	# Permit LAN-only redirected DNS traffic into sing-box dns-in even on hardened INPUT policies.
	iptables -t filter -N PRISMRAY_DNS_IN 2>/dev/null || true
	iptables -t filter -F PRISMRAY_DNS_IN
	iptables -t filter -A PRISMRAY_DNS_IN -i "$LAN_IFACE" -p udp --dport "$DNS_PORT" -j ACCEPT
	iptables -t filter -A PRISMRAY_DNS_IN -i "$LAN_IFACE" -p tcp --dport "$DNS_PORT" -j ACCEPT
	iptables -t filter -I INPUT 1 -j PRISMRAY_DNS_IN

	protect_dhcp_oom
}

stop_tproxy() {
	prev_mark=""
	prev_table=""
	if [ -f "$STATE_FILE" ]; then
		while IFS= read -r line || [ -n "$line" ]; do
			key="${line%%=*}"
			val="$(strip_quotes "${line#*=}")"
			case "$key" in
				FWMARK) prev_mark="$val" ;;
				ROUTE_TABLE) prev_table="$val" ;;
			esac
		done < "$STATE_FILE"
	fi

	delete_prerouting_jumps
	delete_forward_jumps
	delete_dns_redirect_rules
	if command -v ip6tables >/dev/null 2>&1; then
		while true; do
			rule="$(ip6tables -t filter -S FORWARD 2>/dev/null | grep -E ' -j PRISMRAY_V6_BLOCK$' | head -n 1 || true)"
			[ -n "$rule" ] || break
			# shellcheck disable=SC2086
			ip6tables -t filter -D ${rule#-A } 2>/dev/null || break
		done
		ip6tables -t filter -F PRISMRAY_V6_BLOCK 2>/dev/null || true
		ip6tables -t filter -X PRISMRAY_V6_BLOCK 2>/dev/null || true
	fi
	iptables -t mangle -F PRISMRAY_TPROXY 2>/dev/null || true
	iptables -t mangle -X PRISMRAY_TPROXY 2>/dev/null || true
	iptables -t mangle -F PRISMRAY_DIVERT 2>/dev/null || true
	iptables -t mangle -X PRISMRAY_DIVERT 2>/dev/null || true

	clear_policy_route "$FWMARK" "$ROUTE_TABLE"
	if [ -n "$prev_mark" ] && [ -n "$prev_table" ]; then
		if [ "$prev_mark" != "$FWMARK" ] || [ "$prev_table" != "$ROUTE_TABLE" ]; then
			clear_policy_route "$prev_mark" "$prev_table"
		fi
	fi

	remove_dnsmasq_dropin
	rm -f "$STATE_FILE"

	# Restore hardware NAT automatically when transparent proxy is disabled and backup had mtkhnat enabled.
	if [ "$ENABLED" != "1" ] && is_hwnat_present && ! is_hwnat_enabled; then
		if [ -f "${BACKUP_DIR}/mtkhnat" ] && grep -Eq "option[[:space:]]+enable[[:space:]]+'?1'?" "${BACKUP_DIR}/mtkhnat" 2>/dev/null; then
			hwnat_restore
		fi
	fi
}

build_common_bypass_rules() {
	with_divert="${1:-0}"
	iptables -t mangle -N PRISMRAY_TPROXY 2>/dev/null || true
	iptables -t mangle -F PRISMRAY_TPROXY

	# [TOP PRIORITY 1] Source IP bypass range (.1-.99 CIDR split) + custom extra bypass sources
	set -f
	for cidr in $BYPASS_SRC_CIDRS $EXTRA_BYPASS_SRC; do
		iptables -t mangle -A PRISMRAY_TPROXY -s "$cidr" -j RETURN
	done
	set +f

	# [TOP PRIORITY 2] Bypass sing-box's own outbound traffic (anti-loop mark)
	iptables -t mangle -A PRISMRAY_TPROXY -m mark --mark "$OUTBOUND_MARK" -j RETURN

	# [TOP PRIORITY 2b] Fast-path established transparent TCP sockets BEFORE linear dst-CIDR walk
	if [ "$with_divert" = "1" ]; then
		iptables -t mangle -A PRISMRAY_TPROXY -p tcp -m socket --transparent -j PRISMRAY_DIVERT
	fi

	# [TOP PRIORITY 3] Bypass router-local traffic (Web UI, SSH, dnsmasq, Mixed proxy)
	iptables -t mangle -A PRISMRAY_TPROXY -m addrtype --dst-type LOCAL -j RETURN

	# [TOP PRIORITY 3b] Hand port-53 LAN DNS queries to nat PREROUTING (PRISMRAY_DNS) when DNS split is enabled
	if [ "$DNS_ENABLED" = "1" ]; then
		iptables -t mangle -A PRISMRAY_TPROXY -p udp --dport 53 -j RETURN
		iptables -t mangle -A PRISMRAY_TPROXY -p tcp --dport 53 -j RETURN
	fi

	# [TOP PRIORITY 4] Bypass private / reserved / CGNAT / multicast / broadcast + custom dst
	# Skip 100.64.0.0/10 bypass when built-in PrismRay Tailscale endpoint is enabled so LAN clients reach Tailnet.
	cgnat_cidr="100.64.0.0/10"
	if [ "$BUILTIN_TAILSCALE" = "1" ]; then
		cgnat_cidr=""
	fi
	set -f
	for cidr in \
		0.0.0.0/8 \
		10.0.0.0/8 \
		$cgnat_cidr \
		127.0.0.0/8 \
		169.254.0.0/16 \
		172.16.0.0/12 \
		192.168.0.0/16 \
		224.0.0.0/4 \
		240.0.0.0/4 \
		255.255.255.255/32 \
		$EXTRA_BYPASS_DST; do
		iptables -t mangle -A PRISMRAY_TPROXY -d "$cidr" -j RETURN
	done
	set +f

	# [TOP PRIORITY 5] Bypass LAN P2P mesh UDP hole-punching (Tailscale 41641 & ZeroTier 9993)
	iptables -t mangle -A PRISMRAY_TPROXY -p udp --dport 41641 -j RETURN
	iptables -t mangle -A PRISMRAY_TPROXY -p udp --sport 41641 -j RETURN
	iptables -t mangle -A PRISMRAY_TPROXY -p udp --dport 9993 -j RETURN
	iptables -t mangle -A PRISMRAY_TPROXY -p udp --sport 9993 -j RETURN
}

start_tproxy() {
	caller="$1" # "start" | "fw-reload"
	sync_vpn_mixed_guard
	if [ "$ENABLED" != "1" ]; then
		stop_tproxy
		return 0
	fi

	wait_secs=5
	if [ "$caller" = "fw-reload" ]; then
		wait_secs=0
	fi

	if [ "$MODE" = "tproxy" ]; then
		if ! wait_for_tproxy_port "$wait_secs"; then
			stop_tproxy
			[ "$caller" = "fw-reload" ] && return 0
			echo "ERROR: sing-box TPROXY port ${TPROXY_PORT} is not listening; staying Fail-Open" >&2
			return 1
		fi
	else
		if ! wait_for_tun_iface "$wait_secs"; then
			stop_tproxy
			[ "$caller" = "fw-reload" ] && return 0
			echo "ERROR: sing-box TUN interface ${TUN_IFACE} is not present; staying Fail-Open" >&2
			return 1
		fi
	fi

	backup_configs

	if [ "$DISABLE_HWNAT" = "1" ] && is_hwnat_enabled; then
		hwnat_off
	fi

	# Ensure clean slate before mounting
	delete_prerouting_jumps
	delete_forward_jumps
	clear_policy_route "$FWMARK" "$ROUTE_TABLE"

	if [ "$MODE" = "tproxy" ]; then
		# 1. Policy routing table for TPROXY local delivery
		ip route replace local 0.0.0.0/0 dev lo table "$ROUTE_TABLE"
		ip rule add fwmark "$FWMARK" lookup "$ROUTE_TABLE" pref "$ROUTE_PREF"

		# 2. Fast-path DIVERT chain for established transparent TCP sockets
		iptables -t mangle -N PRISMRAY_DIVERT 2>/dev/null || true
		iptables -t mangle -F PRISMRAY_DIVERT
		iptables -t mangle -A PRISMRAY_DIVERT -j MARK --set-mark "$FWMARK"
		iptables -t mangle -A PRISMRAY_DIVERT -j ACCEPT

		# 3. Main PRISMRAY_TPROXY chain (strict top-down bypass + fast DIVERT + TPROXY)
		build_common_bypass_rules 1
		iptables -t mangle -A PRISMRAY_TPROXY -p tcp -j TPROXY --on-ip "$TPROXY_LISTEN" --on-port "$TPROXY_PORT" --tproxy-mark "${FWMARK}/${FWMARK}"
		iptables -t mangle -A PRISMRAY_TPROXY -p udp -j TPROXY --on-ip "$TPROXY_LISTEN" --on-port "$TPROXY_PORT" --tproxy-mark "${FWMARK}/${FWMARK}"
	else
		# 1. Policy routing table steering marked .100+ LAN packets into prismray0 TUN
		ip link set dev "$TUN_IFACE" up 2>/dev/null || true
		sysctl -w net.ipv4.conf.all.rp_filter=0 >/dev/null 2>&1 || true
		sysctl -w "net.ipv4.conf.${TUN_IFACE}.rp_filter=0" >/dev/null 2>&1 || true
		[ -e "/proc/sys/net/ipv4/conf/${LAN_IFACE}/rp_filter" ] && sysctl -w "net.ipv4.conf.${LAN_IFACE}.rp_filter=0" >/dev/null 2>&1 || true

		ip route replace default dev "$TUN_IFACE" table "$ROUTE_TABLE"
		ip rule add fwmark "$FWMARK" lookup "$ROUTE_TABLE" pref "$ROUTE_PREF"

		# 2. Main PRISMRAY_TPROXY chain (identical .1-.99 top bypass + fwmark steer to TUN)
		iptables -t mangle -F PRISMRAY_DIVERT 2>/dev/null || true
		iptables -t mangle -X PRISMRAY_DIVERT 2>/dev/null || true
		build_common_bypass_rules 0
		iptables -t mangle -A PRISMRAY_TPROXY -j MARK --set-mark "$FWMARK"

		# 3. Clamp TCP MSS before permitting forwarding between LAN and prismray0
		iptables -t filter -N PRISMRAY_FORWARD 2>/dev/null || true
		iptables -t filter -F PRISMRAY_FORWARD
		iptables -t filter -A PRISMRAY_FORWARD -o "$TUN_IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
		iptables -t filter -A PRISMRAY_FORWARD -i "$LAN_IFACE" -o "$TUN_IFACE" -j ACCEPT
		iptables -t filter -A PRISMRAY_FORWARD -i "$TUN_IFACE" -o "$LAN_IFACE" -j ACCEPT
		iptables -t filter -I FORWARD 1 -j PRISMRAY_FORWARD
	fi

	# 4. Attach strictly on LAN interface (NEVER WAN)
	iptables -t mangle -A PREROUTING -i "$LAN_IFACE" -j PRISMRAY_TPROXY

	# 4b. Optional global IPv6 leak guard on LAN forward path when IPv6 is disabled
	if command -v ip6tables >/dev/null 2>&1; then
		while true; do
			rule="$(ip6tables -t filter -S FORWARD 2>/dev/null | grep -E ' -j PRISMRAY_V6_BLOCK$' | head -n 1 || true)"
			[ -n "$rule" ] || break
			# shellcheck disable=SC2086
			ip6tables -t filter -D ${rule#-A } 2>/dev/null || break
		done
		ip6tables -t filter -F PRISMRAY_V6_BLOCK 2>/dev/null || true
		ip6tables -t filter -X PRISMRAY_V6_BLOCK 2>/dev/null || true
		if [ "$BLOCK_IPV6" = "1" ]; then
			ip6tables -t filter -N PRISMRAY_V6_BLOCK 2>/dev/null || true
			ip6tables -t filter -F PRISMRAY_V6_BLOCK
			ip6tables -t filter -A PRISMRAY_V6_BLOCK -i "$LAN_IFACE" -d 2000::/3 -j REJECT --reject-with icmp6-adm-prohibited
			ip6tables -t filter -I FORWARD 1 -j PRISMRAY_V6_BLOCK
		fi
	fi

	# 5. Record active state in root-0700 data dir for safe teardown if config changes later
	mkdir -p "$(dirname "$STATE_FILE")"
	cat > "$STATE_FILE" <<EOF
MODE="${MODE}"
LAN_IFACE="${LAN_IFACE}"
FWMARK="${FWMARK}"
ROUTE_TABLE="${ROUTE_TABLE}"
ROUTE_PREF="${ROUTE_PREF}"
EOF

	# 6. Install firewall reload hook & sync Fail-Open per-source NAT DNS redirection
	install_fw_hook
	sync_dns_redirect
}

print_status() {
	sb_ok="false"
	tun_ok="false"
	dns_ok="false"
	ip_rule_ok="false"
	dnsmasq_ok="false"
	hwnat_present="false"
	hwnat_enabled="false"
	backup_ok="false"
	active="false"
	rules_cnt="0"

	if port_listening_tcp "$TPROXY_PORT"; then
		sb_ok="true"
	fi
	if tun_iface_exists; then
		tun_ok="true"
	fi
	if port_listening_udp "$DNS_PORT"; then
		dns_ok="true"
	fi
	rules_cnt="$(iptables -t mangle -S PRISMRAY_TPROXY 2>/dev/null | grep -c '^-A ' || true)"
	[ -n "$rules_cnt" ] || rules_cnt="0"

	if ip rule list 2>/dev/null | grep -Eiq "fwmark ${FWMARK}([ /]|$).*lookup ${ROUTE_TABLE}([[:space:]]|$)"; then
		ip_rule_ok="true"
	fi
	dns_nat_ok="false"
	if iptables -t nat -C PREROUTING -i "$LAN_IFACE" -j PRISMRAY_DNS 2>/dev/null \
		&& iptables -t nat -S PRISMRAY_DNS 2>/dev/null | grep -q ' -j REDIRECT '; then
		dns_nat_ok="true"
		dnsmasq_ok="true"
	elif [ -f "$DNSMASQ_DROPIN" ]; then
		dnsmasq_ok="true"
	fi
	if is_hwnat_present; then
		hwnat_present="true"
	fi
	if is_hwnat_enabled; then
		hwnat_enabled="true"
	fi
	if [ -f "${BACKUP_DIR}/firewall" ] && [ -f "${BACKUP_DIR}/dhcp" ] && [ -f "${BACKUP_DIR}/network" ]; then
		backup_ok="true"
	fi
	engine_ready="false"
	if [ "$MODE" = "tproxy" ]; then
		engine_ready="$sb_ok"
	else
		engine_ready="$tun_ok"
	fi
	if [ "$engine_ready" = "true" ] && [ "$ip_rule_ok" = "true" ] && [ "$rules_cnt" -gt 0 ] \
		&& iptables -t mangle -C PREROUTING -i "$LAN_IFACE" -j PRISMRAY_TPROXY 2>/dev/null; then
		active="true"
	fi

	block_v6_ok="false"
	if command -v ip6tables >/dev/null 2>&1 && ip6tables -t filter -S FORWARD 2>/dev/null | grep -q 'PRISMRAY_V6_BLOCK'; then
		block_v6_ok="true"
	fi

	printf '{"mode":"%s","active":%s,"block_ipv6_active":%s,"iptables_rules":%s,"ip_rule_present":%s,"dnsmasq_active":%s,"dns_nat_active":%s,"hwnat_enabled":%s,"hwnat_present":%s,"backup_present":%s,"singbox_listening":%s,"tun_ready":%s,"dns_listening":%s}\n' \
		"$MODE" "$active" "$block_v6_ok" "$rules_cnt" "$ip_rule_ok" "$dnsmasq_ok" "$dns_nat_ok" "$hwnat_enabled" "$hwnat_present" "$backup_ok" "$sb_ok" "$tun_ok" "$dns_ok"
}

load_conf

ACTION="${1:-status}"
case "$ACTION" in
	backup)
		backup_configs
		;;
	start)
		start_tproxy start
		;;
	stop)
		stop_tproxy
		;;
	reload)
		if [ "$ENABLED" = "1" ]; then
			start_tproxy start
		else
			stop_tproxy
		fi
		;;
	fw-reload)
		start_tproxy fw-reload
		;;
	hwnat-off)
		hwnat_off
		;;
	hwnat-restore)
		hwnat_restore
		;;
	vpn-guard)
		sync_vpn_mixed_guard
		;;
	clear-vpn-guard)
		clear_vpn_mixed_guard
		;;
	unhook)
		clear_vpn_mixed_guard
		remove_fw_hook
		;;
	status)
		print_status
		;;
	*)
		echo "Usage: $0 {backup|start|stop|reload|fw-reload|hwnat-off|hwnat-restore|vpn-guard|clear-vpn-guard|unhook|status}" >&2
		exit 2
		;;
esac

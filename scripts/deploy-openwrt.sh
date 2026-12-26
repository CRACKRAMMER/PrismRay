#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
#
# Build and incrementally deploy PrismRay (Headless Linux Web + ultra-light sing-box + transparent proxy tooling)
# onto OpenWrt / GL.iNet routers (aarch64 / musl / procd / Dropbear SSH without SFTP).
#
# Guardrails:
#   - Default deployment installs TPROXY/TUN helper scripts in dormant mode (ENABLED=0) until enabled via
#     PrismRay Web UI or tproxy.conf, keeping fresh installs isolated to LAN Web/Mixed mode.
#   - Never modifies /etc/config/{network,wireless,dropbear,dhcp,firewall}.
#   - Uploads strictly over tar-over-SSH pipe (Dropbear has no SFTP server) with root:root ownership.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROUTER_SSH="${ROUTER_SSH:-root@192.168.1.1}"
ROUTER_LAN_IP="${ROUTER_LAN_IP:-192.168.1.1}"
WEB_PORT="${WEB_PORT:-2178}"
MIXED_PORT="${MIXED_PORT:-10808}"
XRAY_SOCKS_PORT="${XRAY_SOCKS_PORT:-10809}"
CLASH_PORT="${CLASH_PORT:-9090}"
TPROXY_PORT="${TPROXY_PORT:-12345}"
DNS_PORT="${DNS_PORT:-1053}"
INSTALL_DIR="${INSTALL_DIR:-/opt/prismray}"
SINGBOX_TAGS="${SINGBOX_TAGS:-with_quic,with_wireguard,with_utls,with_clash_api}"
MEM_PROFILE="${MEM_PROFILE:-auto}"
SERVER_GOMEMLIMIT="${SERVER_GOMEMLIMIT:-}"
CORE_GOMEMLIMIT="${CORE_GOMEMLIMIT:-}"
GO_GC="${GO_GC:-}"
SERVER_OOM_SCORE_ADJ="${SERVER_OOM_SCORE_ADJ:-200}"
CORE_OOM_SCORE_ADJ="${CORE_OOM_SCORE_ADJ:-400}"
ROUTER_TZ="${ROUTER_TZ:-CST-8}"
ROUTER_TZ_NAME="${ROUTER_TZ_NAME:-Asia/Shanghai}"
ROUTER_TZ_OFFSET_SEC="${ROUTER_TZ_OFFSET_SEC:-28800}"
BUILD_DIR="${BUILD_DIR:-$ROOT_DIR/artifacts/openwrt}"

BUILD_ONLY=0
SKIP_WEB=0
NO_RESTART=0
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)

usage() {
  cat <<EOF
Usage: $(basename "$0") [options]

Options:
  --build-only          Cross-compile and verify binaries locally without touching the router
  --skip-web            Reuse existing frontend/dist instead of running npm run build
  --no-restart          Upload artifacts and scripts without stopping/restarting procd service
  --host <user@ip>      Target router SSH destination (default: $ROUTER_SSH)
  --lan-ip <ip>         Router LAN IP to bind Web & Mixed proxy (default: $ROUTER_LAN_IP)
  --install-dir <path>  Target deployment path on router (default: $INSTALL_DIR)
  -h, --help            Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build-only) BUILD_ONLY=1; shift ;;
    --skip-web) SKIP_WEB=1; shift ;;
    --no-restart) NO_RESTART=1; shift ;;
    --host)
      [[ $# -ge 2 ]] || { echo "ERROR: --host requires an argument" >&2; exit 2; }
      ROUTER_SSH="$2"; shift 2
      ;;
    --lan-ip)
      [[ $# -ge 2 ]] || { echo "ERROR: --lan-ip requires an argument" >&2; exit 2; }
      ROUTER_LAN_IP="$2"; shift 2
      ;;
    --install-dir)
      [[ $# -ge 2 ]] || { echo "ERROR: --install-dir requires an argument" >&2; exit 2; }
      INSTALL_DIR="$2"; shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

validate_port() {
  local name="$1" val="$2"
  if [[ ! "$val" =~ ^[1-9][0-9]*$ ]] || (( 10#$val < 1 || 10#$val > 65535 )); then
    echo "ERROR: Invalid port ${name}=${val} (expected 1..65535)" >&2
    exit 2
  fi
}

validate_ipv4() {
  local ip="$1"
  if [[ ! "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    return 1
  fi
  local o1="${BASH_REMATCH[1]}" o2="${BASH_REMATCH[2]}" o3="${BASH_REMATCH[3]}" o4="${BASH_REMATCH[4]}"
  (( 10#$o1 <= 255 && 10#$o2 <= 255 && 10#$o3 <= 255 && 10#$o4 <= 255 ))
}

# Strictly validate interpolated path, SSH host, IPv4, ports, and env parameters before SSH/JSON generation.
INSTALL_DIR="$(printf '%s' "$INSTALL_DIR" | sed -E 's#/+#/#g; s#/$##')"
if [[ -z "$INSTALL_DIR" || "$INSTALL_DIR" == "/" || ! "$INSTALL_DIR" =~ ^/[A-Za-z0-9._/-]+$ || "$INSTALL_DIR" == *".."* ]]; then
  echo "ERROR: Invalid --install-dir: $INSTALL_DIR" >&2
  exit 2
fi
if [[ -z "$ROUTER_SSH" || "$ROUTER_SSH" == -* || "$ROUTER_SSH" =~ [[:space:]] || ! "$ROUTER_SSH" =~ ^[A-Za-z0-9._@:-]+$ ]]; then
  echo "ERROR: Invalid --host: $ROUTER_SSH" >&2
  exit 2
fi
if ! validate_ipv4 "$ROUTER_LAN_IP"; then
  echo "ERROR: Invalid IPv4 --lan-ip: $ROUTER_LAN_IP" >&2
  exit 2
fi
validate_port WEB_PORT "$WEB_PORT"
validate_port MIXED_PORT "$MIXED_PORT"
validate_port XRAY_SOCKS_PORT "$XRAY_SOCKS_PORT"
validate_port CLASH_PORT "$CLASH_PORT"
validate_port TPROXY_PORT "$TPROXY_PORT"
validate_port DNS_PORT "$DNS_PORT"
if [[ "$XRAY_SOCKS_PORT" == "$MIXED_PORT" ]]; then
  echo "ERROR: XRAY_SOCKS_PORT ($XRAY_SOCKS_PORT) must not collide with MIXED_PORT ($MIXED_PORT)" >&2
  exit 2
fi
if [[ ! "$MEM_PROFILE" =~ ^(auto|low|balanced|performance|custom)$ ]]; then
  echo "ERROR: Invalid MEM_PROFILE: $MEM_PROFILE" >&2
  exit 2
fi
for kv in "SERVER_GOMEMLIMIT:$SERVER_GOMEMLIMIT" "CORE_GOMEMLIMIT:$CORE_GOMEMLIMIT"; do
  k="${kv%%:*}"; v="${kv#*:}"
  if [[ -n "$v" && ! "$v" =~ ^[0-9]+(KiB|MiB|GiB|B)?$ ]]; then
    echo "ERROR: Invalid ${k}: ${v}" >&2
    exit 2
  fi
done
if [[ -n "$GO_GC" && ! "$GO_GC" =~ ^[0-9]+$ ]]; then
  echo "ERROR: Invalid GO_GC: $GO_GC" >&2
  exit 2
fi
for kv in "SERVER_OOM_SCORE_ADJ:$SERVER_OOM_SCORE_ADJ" "CORE_OOM_SCORE_ADJ:$CORE_OOM_SCORE_ADJ"; do
  k="${kv%%:*}"; v="${kv#*:}"
  if [[ ! "$v" =~ ^(0|-?[1-9][0-9]*)$ ]] || (( v < -1000 || v > 1000 )); then
    echo "ERROR: Invalid ${k}: ${v} (expected -1000..1000)" >&2
    exit 2
  fi
done
if [[ ! "$ROUTER_TZ" =~ ^[A-Za-z0-9_+.,:/\<\>-]+$ ]]; then
  echo "ERROR: Invalid ROUTER_TZ: $ROUTER_TZ" >&2
  exit 2
fi
if [[ ! "$ROUTER_TZ_NAME" =~ ^[A-Za-z0-9_./+-]+$ ]]; then
  echo "ERROR: Invalid ROUTER_TZ_NAME: $ROUTER_TZ_NAME" >&2
  exit 2
fi
if [[ ! "$ROUTER_TZ_OFFSET_SEC" =~ ^-?[0-9]+$ ]]; then
  echo "ERROR: Invalid ROUTER_TZ_OFFSET_SEC: $ROUTER_TZ_OFFSET_SEC" >&2
  exit 2
fi
if [[ ! "$SINGBOX_TAGS" =~ ^[A-Za-z0-9_,]+$ ]]; then
  echo "ERROR: Invalid SINGBOX_TAGS: $SINGBOX_TAGS" >&2
  exit 2
fi

# Derive /24 LAN prefix from ROUTER_LAN_IP (e.g. 192.168.1.1 -> 192.168.1)
LAN_PREFIX="${ROUTER_LAN_IP%.*}"

STAGE_DIR="$BUILD_DIR/stage"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR"

echo "==> [1/4] Preparing frontend static bundle..."
if [[ "$SKIP_WEB" -eq 0 ]]; then
  npm --prefix "$ROOT_DIR/frontend" run build
fi
if [[ ! -f "$ROOT_DIR/frontend/dist/index.html" ]]; then
  echo "ERROR: Missing $ROOT_DIR/frontend/dist/index.html" >&2
  exit 1
fi
cp -r "$ROOT_DIR/frontend/dist" "$STAGE_DIR/web"

echo "==> [2/4] Cross-compiling static aarch64-unknown-linux-musl Rust prismray-server..."
(
  cd "$ROOT_DIR"
  if command -v cargo-zigbuild >/dev/null 2>&1 && command -v zig >/dev/null 2>&1; then
    cargo zigbuild --release --locked --target aarch64-unknown-linux-musl -p prismray-server
  else
    cargo build --release --locked --target aarch64-unknown-linux-musl -p prismray-server
  fi
  cp -f "$ROOT_DIR/target/aarch64-unknown-linux-musl/release/prismray-server" "$STAGE_DIR/prismray-server"
)
chmod 0755 "$STAGE_DIR/prismray-server"

echo "==> [3/4] Cross-compiling static linux/arm64 sing-box (tags: $SINGBOX_TAGS)..."
(
  cd "$ROOT_DIR/backend/singbox-android"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -trimpath -tags "$SINGBOX_TAGS" -ldflags="-s -w" \
    -o "$STAGE_DIR/sing-box" .
)
chmod 0755 "$STAGE_DIR/sing-box"

echo "==> Verifying static ARM aarch64 ELF binaries..."
for bin in "$STAGE_DIR/prismray-server" "$STAGE_DIR/sing-box"; do
  info="$(file "$bin")"
  echo "    $info"
  if [[ "$info" != *"ARM aarch64"* || "$info" != *"statically linked"* ]]; then
    echo "ERROR: Binary is not a statically linked ARM aarch64 ELF: $bin" >&2
    exit 1
  fi
done
ls -lh "$STAGE_DIR/prismray-server" "$STAGE_DIR/sing-box"
du -sh "$STAGE_DIR/web"

# Stage transparent proxy helper script & default dormant tproxy.conf
if [[ ! -f "$ROOT_DIR/scripts/tproxy-openwrt.sh" ]]; then
  echo "ERROR: Missing $ROOT_DIR/scripts/tproxy-openwrt.sh" >&2
  exit 1
fi
cp -f "$ROOT_DIR/scripts/tproxy-openwrt.sh" "$STAGE_DIR/tproxy.sh"
chmod 0755 "$STAGE_DIR/tproxy.sh"

cat > "$STAGE_DIR/tproxy.conf.default" <<EOF
# Managed by PrismRay Router TPROXY (safe key=value format)
ENABLED=0
MODE="tproxy"
LAN_IFACE="br-lan"
LAN_SUBNET="${LAN_PREFIX}.0/24"
BYPASS_START_IP="${LAN_PREFIX}.1"
BYPASS_END_IP="${LAN_PREFIX}.99"
BYPASS_SRC_CIDRS="${LAN_PREFIX}.0/26 ${LAN_PREFIX}.64/27 ${LAN_PREFIX}.96/30"
EXTRA_BYPASS_SRC=""
EXTRA_BYPASS_DST=""
TPROXY_LISTEN="127.0.0.1"
TPROXY_PORT=${TPROXY_PORT}
DNS_ENABLED=1
DNS_LISTEN="0.0.0.0"
DNS_PORT=${DNS_PORT}
FWMARK="0x1"
OUTBOUND_MARK="0xff"
ROUTE_TABLE=100
ROUTE_PREF=100
DISABLE_HWNAT=1
MEM_PROFILE="${MEM_PROFILE}"
SERVER_GOMEMLIMIT="${SERVER_GOMEMLIMIT}"
CORE_GOMEMLIMIT="${CORE_GOMEMLIMIT}"
GO_GC="${GO_GC}"
EOF
chmod 0600 "$STAGE_DIR/tproxy.conf.default"

# Generate default settings template (installed only when settings.json does not exist yet).
cat > "$STAGE_DIR/settings.default.json" <<EOF
{
  "server": {
    "host": "${ROUTER_LAN_IP}",
    "port": ${WEB_PORT},
    "allowed_origins": [
      "http://${ROUTER_LAN_IP}:${WEB_PORT}"
    ]
  },
  "sing_box": {
    "binary_path": "${INSTALL_DIR}/sing-box",
    "config_path": "sing-box.json",
    "mixed_listen": "${ROUTER_LAN_IP}",
    "mixed_port": ${MIXED_PORT},
    "clash_api_port": ${CLASH_PORT},
    "rule_set_dir": "rulesets",
    "auto_update": false
  },
  "xray": {
    "config_path": "xray-sidecar.json",
    "socks_port": ${XRAY_SOCKS_PORT},
    "stats_port": 10085,
    "auto_update": false
  },
  "storage": {
    "database_path": "${INSTALL_DIR}/data/prismray.db",
    "nodes_file": "${INSTALL_DIR}/data/prismray.db"
  }
}
EOF

# Generate OpenWrt procd init script template.
cat > "$STAGE_DIR/prismray.init" <<EOF
#!/bin/sh /etc/rc.common
# PrismRay Headless Linux Web service for OpenWrt / GL.iNet (procd)

START=95
STOP=10
USE_PROCD=1

NAME="prismray"
INSTALL_DIR="${INSTALL_DIR}"
PROG="\${INSTALL_DIR}/prismray-server"
CONFIG="\${INSTALL_DIR}/settings.json"
DATA_DIR="\${INSTALL_DIR}/data"
WEB_DIR="\${INSTALL_DIR}/web"

resolve_mem_tuning() {
	mem_profile="${MEM_PROFILE}"
	srv_limit="${SERVER_GOMEMLIMIT}"
	core_limit="${CORE_GOMEMLIMIT}"
	gc_pct="${GO_GC}"

	if [ -f "\${INSTALL_DIR}/tproxy.conf" ]; then
		while IFS= read -r line || [ -n "\${line}" ]; do
			case "\${line}" in
				""|\#*) continue ;;
			esac
			k="\${line%%=*}"
			v="\${line#*=}"
			v="\${v#\"}" ; v="\${v%\"}"
			v="\${v#\'}" ; v="\${v%\'}"
			case "\${k}" in
				MEM_PROFILE) [ -n "\${v}" ] && mem_profile="\${v}" ;;
				SERVER_GOMEMLIMIT) [ -n "\${v}" ] && srv_limit="\${v}" ;;
				CORE_GOMEMLIMIT) [ -n "\${v}" ] && core_limit="\${v}" ;;
				GO_GC) [ -n "\${v}" ] && gc_pct="\${v}" ;;
			esac
		done < "\${INSTALL_DIR}/tproxy.conf"
	fi

	auto_srv="24MiB"
	auto_core="40MiB"
	auto_gc="45"
	case "\${mem_profile}" in
		low)
			auto_srv="16MiB"; auto_core="24MiB"; auto_gc="30"
			;;
		balanced)
			auto_srv="32MiB"; auto_core="64MiB"; auto_gc="60"
			;;
		performance)
			auto_srv="48MiB"; auto_core="96MiB"; auto_gc="80"
			;;
		custom)
			auto_srv="32MiB"; auto_core="64MiB"; auto_gc="60"
			;;
		*)
			mem_kb="\$(awk '/^MemTotal:/ {print \$2; exit}' /proc/meminfo 2>/dev/null || echo 0)"
			mem_mb="\$((mem_kb / 1024))"
			if [ "\${mem_mb}" -lt 192 ]; then
				auto_srv="16MiB"; auto_core="24MiB"; auto_gc="30"
			elif [ "\${mem_mb}" -lt 384 ]; then
				auto_srv="20MiB"; auto_core="36MiB"; auto_gc="40"
			elif [ "\${mem_mb}" -lt 640 ]; then
				auto_srv="24MiB"; auto_core="48MiB"; auto_gc="50"
			elif [ "\${mem_mb}" -lt 1024 ]; then
				auto_srv="32MiB"; auto_core="64MiB"; auto_gc="60"
			else
				auto_srv="48MiB"; auto_core="96MiB"; auto_gc="80"
			fi
			;;
	esac

	if [ "\${mem_profile}" != "custom" ]; then
		EFF_SERVER_GOMEMLIMIT="\${auto_srv}"
		EFF_CORE_GOMEMLIMIT="\${auto_core}"
		EFF_GO_GC="\${auto_gc}"
	else
		EFF_SERVER_GOMEMLIMIT="\${srv_limit:-\$auto_srv}"
		EFF_CORE_GOMEMLIMIT="\${core_limit:-\$auto_core}"
		EFF_GO_GC="\${gc_pct:-\$auto_gc}"
	fi
}

start_service() {
	[ -x "\${PROG}" ] || return 1
	mkdir -p "\${DATA_DIR}" "\${INSTALL_DIR}/backup"

	# Shield DHCP / LAN DNS daemons from Linux OOM killer on low-RAM routers.
	for svc in dnsmasq odhcpd; do
		for pid in \$(pidof "\${svc}" 2>/dev/null || true); do
			[ -w "/proc/\${pid}/oom_score_adj" ] && printf '%s' '-500' > "/proc/\${pid}/oom_score_adj" 2>/dev/null || true
		done
	done

	resolve_mem_tuning

	procd_open_instance "\${NAME}"
	procd_set_param command "\${PROG}" \
		--mode web \
		--config "\${CONFIG}" \
		--data-dir "\${DATA_DIR}" \
		--web-dir "\${WEB_DIR}"
	procd_set_param env \
		GOMEMLIMIT="\${EFF_SERVER_GOMEMLIMIT}" \
		GOGC="\${EFF_GO_GC}" \
		PRISMRAY_OOM_SCORE_ADJ="${SERVER_OOM_SCORE_ADJ}" \
		PRISMRAY_CORE_GOMEMLIMIT="\${EFF_CORE_GOMEMLIMIT}" \
		PRISMRAY_CORE_GOGC="\${EFF_GO_GC}" \
		PRISMRAY_CORE_OOM_SCORE_ADJ="${CORE_OOM_SCORE_ADJ}" \
		TZ="${ROUTER_TZ}" \
		PRISMRAY_TZ_NAME="${ROUTER_TZ_NAME}" \
		PRISMRAY_TZ_OFFSET_SEC="${ROUTER_TZ_OFFSET_SEC}"
	procd_set_param limits nofile="65536 65536"
	procd_set_param term_timeout 15
	procd_set_param respawn 3600 5 5
	procd_set_param stdout 1
	procd_set_param stderr 1
	procd_close_instance
}

stop_service() {
	# Fail-Open: ensure TPROXY iptables & dnsmasq drop-in are cleared when service stops.
	if [ -x "\${INSTALL_DIR}/tproxy.sh" ]; then
		"\${INSTALL_DIR}/tproxy.sh" stop >/dev/null 2>&1 || true
	fi
}

service_triggers() {
	procd_add_reload_trigger "prismray"
}
EOF
chmod 0755 "$STAGE_DIR/prismray.init"

# Generate one-click rollback / uninstall script (cleans up service, TPROXY/TUN rules, and backups).
cat > "$STAGE_DIR/uninstall.sh" <<EOF
#!/bin/sh
set -eu

INSTALL_DIR="${INSTALL_DIR}"
BACKUP_DIR="\${INSTALL_DIR}/backup"

echo "==> Stopping and disabling PrismRay procd service..."
if [ -x /etc/init.d/prismray ]; then
	/etc/init.d/prismray stop >/dev/null 2>&1 || true
	/etc/init.d/prismray disable >/dev/null 2>&1 || true
	rm -f /etc/init.d/prismray
fi

# Tear down transparent proxy iptables / ip rule / firewall.user hook / dnsmasq drop-in.
if [ -x "\${INSTALL_DIR}/tproxy.sh" ]; then
	echo "==> Clearing transparent proxy firewall, routing rules, and firewall.user hook..."
	"\${INSTALL_DIR}/tproxy.sh" stop >/dev/null 2>&1 || true
	"\${INSTALL_DIR}/tproxy.sh" unhook >/dev/null 2>&1 || true
fi
DNSMASQ_CHANGED=0
for f in /tmp/dnsmasq.d/99-prismray-dns.conf /tmp/dnsmasq.d/prismray.conf; do
	if [ -f "\$f" ]; then
		rm -f "\$f"
		DNSMASQ_CHANGED=1
	fi
done
if [ "\${DNSMASQ_CHANGED}" -eq 1 ] && [ -x /etc/init.d/dnsmasq ]; then
	/etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
fi

# Restore any router system backups if present.
RESTORED=0
for cfg in firewall dhcp network mtkhnat; do
	if [ -f "\${BACKUP_DIR}/\${cfg}" ]; then
		echo "==> Restoring /etc/config/\${cfg} from backup..."
		cp -f "\${BACKUP_DIR}/\${cfg}" "/etc/config/\${cfg}"
		RESTORED=1
	fi
done
if [ -f "\${BACKUP_DIR}/firewall.user" ]; then
	echo "==> Restoring /etc/firewall.user from backup..."
	cp -f "\${BACKUP_DIR}/firewall.user" /etc/firewall.user
	RESTORED=1
fi
if [ "\${RESTORED}" -eq 1 ]; then
	[ -x /etc/init.d/mtkhnat ] && /etc/init.d/mtkhnat restart >/dev/null 2>&1 || true
	[ -x /etc/init.d/mtk-hwnat-post ] && /etc/init.d/mtk-hwnat-post start >/dev/null 2>&1 || true
	[ -x /etc/init.d/dnsmasq ] && /etc/init.d/dnsmasq restart >/dev/null 2>&1 || true
	[ -x /etc/init.d/firewall ] && /etc/init.d/firewall restart >/dev/null 2>&1 || true
fi

echo "==> Removing \${INSTALL_DIR}..."
rm -rf "\${INSTALL_DIR}"
echo "PrismRay uninstalled cleanly."
EOF
chmod 0755 "$STAGE_DIR/uninstall.sh"

if [[ "$BUILD_ONLY" -eq 1 ]]; then
  echo "==> --build-only set; staged artifacts ready at $STAGE_DIR"
  exit 0
fi

echo "==> [4/4] Uploading staged bundle to ${ROUTER_SSH}:${INSTALL_DIR} via tar-over-SSH..."
if [[ "$NO_RESTART" -eq 0 ]]; then
  ssh "${SSH_OPTS[@]}" -- "$ROUTER_SSH" "
    set -eu
    if [ -x /etc/init.d/prismray ]; then
      /etc/init.d/prismray stop >/dev/null 2>&1 || true
      i=0
      while [ \$i -lt 18 ]; do
        if command -v pidof >/dev/null 2>&1; then
          pidof prismray-server >/dev/null 2>&1 || break
        elif command -v pgrep >/dev/null 2>&1; then
          pgrep -f '${INSTALL_DIR}/prismray-server' >/dev/null 2>&1 || break
        else
          break
        fi
        sleep 1
        i=\$((i + 1))
      done
    fi
    mkdir -p '${INSTALL_DIR}' '${INSTALL_DIR}/data' '${INSTALL_DIR}/backup'
  "
else
  ssh "${SSH_OPTS[@]}" -- "$ROUTER_SSH" "
    set -eu
    mkdir -p '${INSTALL_DIR}' '${INSTALL_DIR}/data' '${INSTALL_DIR}/backup'
  "
fi

tar --owner=0 --group=0 --numeric-owner -C "$STAGE_DIR" -czf - \
  prismray-server \
  sing-box \
  web \
  tproxy.sh \
  tproxy.conf.default \
  settings.default.json \
  prismray.init \
  uninstall.sh | ssh "${SSH_OPTS[@]}" -- "$ROUTER_SSH" "
  set -eu
  TMP_EXTRACT='${INSTALL_DIR}/.upload_tmp'
  trap 'rm -rf \"\${TMP_EXTRACT}\"' EXIT
  rm -rf \"\${TMP_EXTRACT}\"
  mkdir -p \"\${TMP_EXTRACT}\"
  tar -xzf - -C \"\${TMP_EXTRACT}\"

  mv -f \"\${TMP_EXTRACT}/prismray-server\" '${INSTALL_DIR}/prismray-server'
  mv -f \"\${TMP_EXTRACT}/sing-box\" '${INSTALL_DIR}/sing-box'
  mv -f \"\${TMP_EXTRACT}/tproxy.sh\" '${INSTALL_DIR}/tproxy.sh'
  chmod 0755 '${INSTALL_DIR}/prismray-server' '${INSTALL_DIR}/sing-box' '${INSTALL_DIR}/tproxy.sh'

  rm -rf '${INSTALL_DIR}/web.old'
  if [ -d '${INSTALL_DIR}/web' ]; then
    mv '${INSTALL_DIR}/web' '${INSTALL_DIR}/web.old'
  fi
  if mv \"\${TMP_EXTRACT}/web\" '${INSTALL_DIR}/web'; then
    rm -rf '${INSTALL_DIR}/web.old'
  else
    [ -d '${INSTALL_DIR}/web.old' ] && mv '${INSTALL_DIR}/web.old' '${INSTALL_DIR}/web' || true
    exit 1
  fi

  mv -f \"\${TMP_EXTRACT}/uninstall.sh\" '${INSTALL_DIR}/uninstall.sh'
  chmod 0755 '${INSTALL_DIR}/uninstall.sh'

  if [ ! -f '${INSTALL_DIR}/tproxy.conf' ]; then
    mv \"\${TMP_EXTRACT}/tproxy.conf.default\" '${INSTALL_DIR}/tproxy.conf'
    chmod 0600 '${INSTALL_DIR}/tproxy.conf'
  else
    rm -f \"\${TMP_EXTRACT}/tproxy.conf.default\"
  fi

  if [ ! -f '${INSTALL_DIR}/settings.json' ]; then
    mv \"\${TMP_EXTRACT}/settings.default.json\" '${INSTALL_DIR}/settings.json'
    chmod 0600 '${INSTALL_DIR}/settings.json'
  else
    rm -f \"\${TMP_EXTRACT}/settings.default.json\"
  fi

  mv -f \"\${TMP_EXTRACT}/prismray.init\" '${INSTALL_DIR}/prismray.init'
  chmod 0755 '${INSTALL_DIR}/prismray.init'
  rm -rf \"\${TMP_EXTRACT}\"
  chown -R root:root '${INSTALL_DIR}'
"

if [[ "$NO_RESTART" -eq 0 ]]; then
  echo "==> Installing /etc/init.d/prismray, enabling boot autostart, and starting service..."
  ssh "${SSH_OPTS[@]}" -- "$ROUTER_SSH" "
    set -eu
    cp -f '${INSTALL_DIR}/prismray.init' /etc/init.d/prismray
    chmod 0755 /etc/init.d/prismray
    /etc/init.d/prismray enable
    /etc/init.d/prismray restart
    '${INSTALL_DIR}/tproxy.sh' vpn-guard >/dev/null 2>&1 || true
    sleep 2
    /etc/init.d/prismray running && echo 'procd status: RUNNING' || echo 'procd status: NOT RUNNING'
  "
else
  echo "==> --no-restart set; binaries uploaded to ${INSTALL_DIR} (init script staged at ${INSTALL_DIR}/prismray.init)."
fi

echo "==> Done."

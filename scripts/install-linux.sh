#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
name=directlink
unit=/etc/systemd/system/directlink.service
config=/etc/directlink-system
bin=/usr/local/lib/directlink
state=/var/lib/directlink
journal=$config/owned-rules.json
script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
build_dir=$script_dir/../target/release
sidecars=
invite=
subnet=10.144.0.0/16
kernel=0
dry=0
uninstall=0
relays=()
dns=()
die() { echo "$1" >&2; exit 1; }
usage() {
    cat <<'EOF'
install-linux.sh [--dry-run] [--bin-dir DIR] [--sidecar-dir DIR] [--invite-file FILE]
                 [--kernel-tun --relay-ip IPv4 ...] [--subnet CIDR] [--dns IP ...]
install-linux.sh --uninstall [--dry-run]
EOF
}
while (($#)); do
    case "$1" in
        --dry-run) dry=1;;
        --uninstall) uninstall=1;;
        --kernel-tun) kernel=1;;
        --help|-h) usage; exit;;
        --bin-dir|--sidecar-dir|--invite-file|--relay-ip|--subnet|--dns)
            (($#>=2)) || die 'Missing option value.'
            case "$1" in
                --bin-dir) build_dir=$2;; --sidecar-dir) sidecars=$2;; --invite-file) invite=$2;;
                --relay-ip) relays+=("$2");; --subnet) subnet=$2;; --dns) dns+=("$2");;
            esac
            shift;;
        *) die 'Unknown option. Use --help.';;
    esac
    shift
done
emit_unit() {
    local uid=$1
    cat <<EOF
[Unit]
Description=DirectLink tunnel
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=$name
Group=$name
UMask=0077
Environment=DIRECTLINK_HOME=$state
Environment=DIRECTLINK_SIDECAR_DIR=$bin
Environment=PATH=/usr/sbin:/usr/bin:/sbin:/bin
WorkingDirectory=$state
ExecStart=$bin/directlinkd up
Restart=on-failure
RestartSec=3
KillMode=control-group
NoNewPrivileges=yes
PrivateMounts=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths=$state $config
EOF
    if ((kernel)); then
        local args=()
        for ip in "${relays[@]}"; do args+=(--relay "$ip"); done
        cat <<EOF
Environment=DIRECTLINK_KERNEL_TUN=1
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
BindReadOnlyPaths=$config/resolv.conf:/etc/resolv.conf
BindReadOnlyPaths=$config/nsswitch.conf:/etc/nsswitch.conf
ExecStartPre=+$bin/directlinkd linux-rules apply --journal $journal --uid $uid --subnet $subnet ${args[*]}
ExecStopPost=+$bin/directlinkd linux-rules remove --journal $journal
EOF
    fi
    cat <<EOF

[Install]
WantedBy=multi-user.target
EOF
}
if ((!uninstall)); then
    if ((kernel && ${#relays[@]}==0)); then die 'Specify at least one --relay-ip for Kernel TUN.'; fi
    python3 - "$subnet" "${relays[@]}" -- "${dns[@]}" <<'PY'
import ipaddress as ip, sys
try:
    sep=sys.argv.index('--')
    net=ip.IPv4Network(sys.argv[1])
    assert any(net.subnet_of(ip.IPv4Network(n)) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))
    assert net.prefixlen <= 29 and sep <= 18
    for v in sys.argv[2:sep]: ip.IPv4Address(v)
    for v in sys.argv[sep+1:]: ip.ip_address(v)
except (ValueError, AssertionError):
    sys.exit('Invalid subnet, relay or DNS address.')
PY
fi
if ((dry)); then
    if ((uninstall)); then
        echo "Stop directlink.service, remove the recorded policy rules, unit, service profile, binaries and service account."
    else
        echo "# Preview. UID 1001 stands for the allocated service UID."
        emit_unit 1001
    fi
    exit
fi
((EUID==0)) || die 'Run the installer as root or use --dry-run.'
exec 9</etc/systemd/system
flock -x 9
managed=0
if [[ -f $config/install.uid && ! -L $config && ! -L $config/install.uid ]]; then
    read -r saved_uid < "$config/install.uid"
    current_uid=$(id -u "$name" 2>/dev/null || true)
    [[ $saved_uid =~ ^[1-9][0-9]*$ ]] || die 'Invalid service ownership record.'
    if [[ $current_uid != "$saved_uid" ]]; then
        [[ $uninstall == 1 && -z $current_uid ]] || die 'Service account ownership changed.'
    fi
    managed=1
fi
if ((uninstall)); then
    ((managed)) || { echo 'No managed installation.'; exit; }
    if [[ -e $unit ]]; then systemctl disable --now directlink.service; fi
    if [[ -e $journal ]]; then "$bin/directlinkd" linux-rules remove --journal "$journal"; fi
    rm -f -- "$unit"
    systemctl daemon-reload
    if [[ -n $current_uid ]]; then userdel "$name"; fi
    if getent group "$name" >/dev/null; then groupdel "$name"; fi
    rm -rf -- "$state" "$config" "$bin"
    echo 'DirectLink uninstalled.'
    exit
fi
if [[ -z $sidecars ]]; then
    case $(uname -m) in x86_64) arch=x64;; aarch64|arm64) arch=arm64;; *) die 'Specify --sidecar-dir for this architecture.';; esac
    sidecars=$script_dir/../.directlink/easytier/2.6.4/linux-$arch
fi
for file in "$build_dir/directlinkd" "$sidecars/easytier-core" "$sidecars/easytier-cli"; do
    [[ -f $file && -x $file ]] || die 'Build directlinkd and provide the pinned EasyTier binaries first.'
done
if [[ -n $invite ]]; then
    [[ -f $invite && ! -L $invite && $(stat -c %a "$invite") =~ ^[46]00$ ]] || die 'Invite file must be a private regular file.'
    ((!managed)) || die 'This service already has a profile.'
fi
if ((!managed)); then
    for path in "$unit" "$config" "$bin" "$state"; do
        [[ ! -e $path && ! -L $path ]] || die 'An unmanaged installation path already exists.'
    done
    if getent passwd "$name" >/dev/null || getent group "$name" >/dev/null; then die 'An unmanaged account already exists.'; fi
    fragment=$(systemctl show -p FragmentPath --value directlink.service) || { [[ $? == 4 ]] || die 'Cannot query systemd.'; }
    [[ -z $fragment ]] || die 'An unmanaged unit already exists.'
fi
stage=$(mktemp -d)
created_account=0
touched=0
previous_active=0
previous_enabled=0
cleanup() {
    local code=$?
    trap - EXIT
    set +e
    if ((code!=0 && touched)); then
        # Keep the recovery journal/assets if the kernel rejects an owned deletion.
        if [[ -e $unit ]]; then systemctl stop directlink.service; fi
        if [[ -e $journal ]]; then
            "$bin/directlinkd" linux-rules remove --journal "$journal" || { echo 'Routing rollback pending. Preserve the installation and retry --uninstall.' >&2; exit "$code"; }
        fi
        if ((managed)); then
            cp -a -- "$stage/previous-unit" "$unit"
            cp -a -- "$stage/previous-bin/." "$bin"
            rm -f "$config/resolv.conf" "$config/nsswitch.conf"
            cp -a -- "$stage/previous-config/." "$config"
            systemctl daemon-reload
            if ((previous_enabled)); then systemctl enable directlink.service; else systemctl disable directlink.service; fi
            if ((previous_active)); then systemctl start directlink.service; fi
        else
            if [[ -e $unit ]]; then systemctl disable directlink.service; fi
            rm -f -- "$unit"
            systemctl daemon-reload
            if ((created_account)); then userdel "$name"; getent group "$name" >/dev/null && groupdel "$name"; fi
            rm -rf -- "$state" "$config" "$bin"
        fi
    fi
    rm -rf -- "$stage"
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if ((managed)); then
    systemctl is-active --quiet directlink.service && previous_active=1
    systemctl is-enabled --quiet directlink.service && previous_enabled=1
    cp -a -- "$unit" "$stage/previous-unit"
    cp -a -- "$bin" "$stage/previous-bin"
    cp -a -- "$config" "$stage/previous-config"
    rm -f "$stage/previous-config/owned-rules.json"
    touched=1
    systemctl stop directlink.service
else
    touched=1
    useradd --system --user-group --home-dir "$state" --no-create-home --shell /usr/sbin/nologin "$name"
    created_account=1
fi
service_uid=$(id -u "$name")
install -d -m 0755 "$config" "$bin"
install -d -m 0700 -o "$name" -g "$name" "$state"
echo "$service_uid" > "$config/install.uid"
install -m 0755 "$build_dir/directlinkd" "$sidecars/easytier-core" "$sidecars/easytier-cli" "$bin/"
as_service=(runuser -u "$name" -- env -u DISPLAY -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS "$bin/directlinkd" --home "$state")
if ((!managed)); then
    if [[ -n $invite ]]; then "${as_service[@]}" pair join < "$invite" >/dev/null
    else "${as_service[@]}" init --subnet "$subnet" >/dev/null; fi
fi
if ((kernel)); then
    subnet=$("${as_service[@]}" profile-subnet)
    if ((${#dns[@]})); then
        printf 'nameserver %s\n' "${dns[@]}" > "$config/resolv.conf"
    elif [[ -s /run/systemd/resolve/resolv.conf ]]; then
        cp -L /run/systemd/resolve/resolv.conf "$config/resolv.conf"
    else
        cp -L /etc/resolv.conf "$config/resolv.conf"
    fi
    awk '/^[[:space:]]*hosts:/ {print "hosts: files dns"; found=1; next} {print} END {if (!found) print "hosts: files dns"}' /etc/nsswitch.conf > "$config/nsswitch.conf"
    chmod 0644 "$config"/{resolv,nsswitch}.conf
fi
emit_unit "$service_uid" > "$stage/unit"
install -m 0644 "$stage/unit" "$unit"
systemctl daemon-reload
systemctl enable --now directlink.service
echo 'DirectLink installed.'


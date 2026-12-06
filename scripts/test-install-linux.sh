#!/usr/bin/env bash
# Test the actual installer with isolated /etc, /run, /var, /tmp and a private network.
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")/.." && pwd)
if [[ $0 != /spec ]]; then
    exec bwrap --unshare-all --uid 0 --gid 0 --die-with-parent --cap-add CAP_NET_ADMIN \
        --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/sbin /sbin \
        --symlink usr/lib /lib --symlink usr/lib64 /lib64 --dev /dev --proc /proc \
        --tmpfs /etc --tmpfs /run --tmpfs /tmp --tmpfs /var --tmpfs /usr/local/lib \
        --ro-bind "$root/scripts/install-linux.sh" /installer \
        --ro-bind "$root/scripts/test-install-linux.sh" /spec \
        --ro-bind "${1:-$root/target/debug/directlinkd}" /tested-directlinkd \
        /bin/bash /spec
fi
mkdir -p /etc/systemd/system /mock /input /var/lib /etc/iproute2 /etc/alternatives
ln -s /usr/bin/mawk /etc/alternatives/awk
printf 'hosts: files dns\n' >/etc/nsswitch.conf
cat >/mock/systemctl <<'MOCK'
#!/bin/bash
echo "$*" >> /tmp/systemctl-log
case $1 in
  enable) if [[ -e /tmp/fail-enable ]]; then rm /tmp/fail-enable; exit 1; fi; touch /tmp/enabled /tmp/active;;
  start) touch /tmp/active;; stop) rm -f /tmp/active;;
  disable) rm -f /tmp/enabled /tmp/active;;
  is-active) test -e /tmp/active;; is-enabled) test -e /tmp/enabled;;
esac
MOCK
cat >/mock/getent <<'MOCK'
#!/bin/sh
test -f /tmp/account
MOCK
cat >/mock/useradd <<'MOCK'
#!/bin/sh
touch /tmp/account
MOCK
cat >/mock/userdel <<'MOCK'
#!/bin/sh
rm /tmp/account
MOCK
cat >/mock/id <<'MOCK'
#!/bin/sh
if [ "$*" = "-u directlink" ]; then test -e /tmp/account && echo 1007; else exec /usr/bin/id "$@"; fi
MOCK
cat >/mock/install <<'MOCK'
#!/bin/bash
args=()
while (($#)); do case "$1" in -o|-g) shift;; *) args+=("$1");; esac; shift; done
exec /usr/bin/install "${args[@]}"
MOCK
cat >/mock/runuser <<'MOCK'
#!/bin/bash
shift 3
exec "$@"
MOCK
# The rootless namespace maps only UID 0. Record the generated service selector,
# then exercise the identical kernel add/del with its one mapped UID.
cat >/mock/ip <<'MOCK'
#!/bin/bash
args=()
for arg in "$@"; do
    if [[ $arg == 1007-1007 ]]; then echo generated-uidrange >>/tmp/uid-test; arg=0-0; fi
    args+=("$arg")
done
exec /usr/sbin/ip "${args[@]}"
MOCK
chmod +x /mock/*
export PATH=/mock:/usr/sbin:/usr/bin:/sbin:/bin
cp /tested-directlinkd /input/directlinkd
for exe in easytier-core easytier-cli; do cp /usr/bin/true "/input/$exe"; done
opts=(--kernel-tun --relay-ip 198.51.100.10 --dns 192.0.2.53 --sidecar-dir /input --bin-dir /input)
bash /installer --dry-run "${opts[@]}" > /tmp/preview
grep -Fqx 'PrivateMounts=yes' /tmp/preview
grep -Fq 'BindReadOnlyPaths=/etc/directlink-system/nsswitch.conf:/etc/nsswitch.conf' /tmp/preview
grep -Fq 'linux-rules apply' /tmp/preview
bash /installer --dry-run --uninstall >/dev/null
if bash /installer --dry-run --kernel-tun --relay-ip 'bad argument' 2>/dev/null; then exit 1; fi
test ! -e /tmp/systemctl-log && test ! -e /tmp/account
touch /tmp/fail-enable
if bash /installer "${opts[@]}"; then exit 1; fi
for path in /tmp/account /var/lib/directlink /etc/directlink-system /etc/systemd/system/directlink.service /usr/local/lib/directlink; do test ! -e "$path"; done
bash /installer "${opts[@]}"
grep -Fqx 'nameserver 192.0.2.53' /etc/directlink-system/resolv.conf
grep -Fq -- '--uid 1007' /etc/systemd/system/directlink.service
ip -4 rule add priority 100 to 192.0.2.0/24 lookup main
baseline=$(ip -4 rule show)
helper=(/tested-directlinkd linux-rules)
"${helper[@]}" apply --uid 1007 --relay 198.51.100.10
rules=$(ip -4 rule show)
test -s /tmp/uid-test
[[ $rules == *'uidrange 0-0'* && $rules == *'to 198.51.100.10'* && $rules == *'to 10.144.0.0/16'* ]]
"${helper[@]}" apply --uid 1007 --relay 198.51.100.10
[[ $(ip -4 rule show) == "$rules" ]]
"${helper[@]}" remove
[[ $(ip -4 rule show) == "$baseline" ]]
bash /installer "${opts[@]}"
touch /tmp/fail-enable
if bash /installer --bin-dir /input --sidecar-dir /input; then exit 1; fi
grep -Fqx 'Environment=DIRECTLINK_KERNEL_TUN=1' /etc/systemd/system/directlink.service
test -e /tmp/active
"${helper[@]}" apply --uid 1007 --relay 198.51.100.10
bash /installer --uninstall
[[ $(ip -4 rule show) == "$baseline" ]]
bash /installer --uninstall
for path in /tmp/account /var/lib/directlink /etc/directlink-system /etc/systemd/system/directlink.service /usr/local/lib/directlink; do test ! -e "$path"; done
echo 'Installer preview, failed install, upgrade rollback, real namespace rules and clean uninstall passed.'


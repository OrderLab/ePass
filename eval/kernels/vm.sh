#!/usr/bin/env bash
# Guest manager for the evaluation guests.
# usage: vm.sh keygen|image|up|down|status|reset|console|list [name]
#   keygen         create the guest ssh key at $EVAL_GUEST_KEY (once)
#   image          download the Ubuntu base image into $EVAL_IMAGES/base.img and verify its sha256
#   up <name>      create overlay+seed if missing, boot the guest in the background, wait for ssh
#   down <name>    poweroff via ssh (kill after 60 s)
#   status [name]  running?  pid, port, uname -r  (no name: all guests)
#   reset <name>   (guest must be down) delete the guest's overlay, seed and known_hosts => fresh Ubuntu next `up`
#   console <name> tail the serial console log ($EVAL_LOGS/<name>.console)
# Guests are fixed (name -> kernel series, vCPUs, memory; the ssh port comes from env.sh). Override with CPUS=/MEMORY= in
# the environment; extra kernel command line words with EVAL_APPEND='preempt=full nokaslr' (applies at `up`).
# A guest boots the bzImage of its series from $EVAL_KBUILD/<series>/arch/x86/boot/bzImage (build it with kernels/kbuild.sh).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../env.sh"

IMG=$EVAL_IMAGES
RUN=$EVAL_RUN
LOGS=$EVAL_LOGS
KEY=$EVAL_GUEST_KEY
SSHDIR=$(dirname "$KEY")
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BASE_URL=https://cloud-images.ubuntu.com/minimal/releases/noble/release
BASE_NAME=ubuntu-24.04-minimal-cloudimg-amd64.img
# sha256 of $BASE_NAME at the time of the evaluation; `image` also compares with the current SHA256SUMS of the release directory.
BASE_SHA256=d80fe50055e780901549d0dfab203551d79e31cb0fa9ac2b4d45efa1e8a51052

declare -A KVER=( [g612a]=6.12 [g612b]=6.12 [g66]=6.6 [g612c]=6.12 [g612d]=6.12 [g66b]=6.6 [g6666]=6.6.66 [g618]=6.18 [g728]=7.2 )
declare -A NCPU=( [g612a]=6 [g612b]=4 [g66]=4 [g612c]=4 [g612d]=3 [g66b]=3 [g6666]=3 [g618]=4 [g728]=4 )
declare -A NMEM=( [g612a]=8G [g612b]=6G [g66]=6G [g612c]=6G [g612d]=4G [g66b]=4G [g6666]=4G [g618]=6G [g728]=6G )
NAMES="g612a g612b g66 g612c g612d g66b g6666 g618 g728"

die() { echo "vm.sh: $*" >&2; exit 1; }

check_name() {
    [[ -n "${1:-}" && -n "${KVER[$1]:-}" ]] || die "unknown guest '${1:-}' (valid: $NAMES)"
    guest_port "$1" >/dev/null || die "no ssh port for $1"
}

pidfile() { echo "$RUN/$1.pid"; }
is_running() {
    local pf; pf=$(pidfile "$1")
    [[ -s $pf ]] || return 1
    local pid; pid=$(cat "$pf")
    [[ -d /proc/$pid ]] && tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null | grep -q "qemu-system.*$1.qcow2"
}

ssh_base() {   # $1 = name
    echo ssh -i "$KEY" -p "$(guest_port "$1")" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 \
        -o "UserKnownHostsFile=$SSHDIR/known_hosts.$1" -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR \
        -o ServerAliveInterval=30
}

cmd_keygen() {
    [[ -f $KEY ]] && { echo "key exists: $KEY"; return 0; }
    mkdir -p "$SSHDIR"; chmod 700 "$SSHDIR"
    ssh-keygen -q -t ed25519 -N '' -C "evaluation-guest" -f "$KEY"
    echo "created $KEY (guest login key only; it is never committed)"
}

cmd_image() {
    mkdir -p "$IMG"
    if [[ ! -s $IMG/base.img ]]; then
        curl --fail --location --retry 3 "$BASE_URL/$BASE_NAME" -o "$IMG/base.img.part"
        mv "$IMG/base.img.part" "$IMG/base.img"
    fi
    printf '%s  %s\n' "$BASE_SHA256" "$IMG/base.img" | sha256sum --check --status \
        || die "base image does not match the pinned sha256 $BASE_SHA256 (the release directory may have a newer image; compare with $BASE_URL/SHA256SUMS)"
    chmod 444 "$IMG/base.img"
    echo "base image ok: $IMG/base.img"
}

ensure_disk() {
    local n=$1
    mkdir -p "$RUN" "$LOGS"
    [[ -s $IMG/base.img ]] || die "missing $IMG/base.img (run: $0 image)"
    [[ -s $KEY.pub ]] || die "missing $KEY.pub (run: $0 keygen)"
    [[ -s $IMG/cloud.cpio.gz ]] || "$HERE/scripts/mkinitrd.sh" >/dev/null
    if [[ ! -f $IMG/$n.qcow2 ]]; then
        qemu-img create -q -f qcow2 -F qcow2 -b "$IMG/base.img" "$IMG/$n.qcow2" 40G
        rm -f "$IMG/seed-$n.img" "$SSHDIR/known_hosts.$n"
    fi
    if [[ ! -f $IMG/seed-$n.img ]]; then
        local d; d=$(mktemp -d "$RUN/seed.XXXXXX")
        cat > "$d/user-data" <<CLOUD
#cloud-config
hostname: $n
manage_etc_hosts: true
disable_root: true
ssh_pwauth: false
package_update: false
package_upgrade: false
users:
  - name: $EVAL_GUEST_USER
    groups: [adm, sudo]
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$KEY.pub")
write_files:
  - path: /etc/systemd/system/systemd-networkd-wait-online.service.d/eval.conf
    content: |
      [Service]
      ExecStart=
      ExecStart=/usr/lib/systemd/systemd-networkd-wait-online -i eth0 --timeout=30
bootcmd:
  - [sh, -c, 'systemctl mask --now snapd.service snapd.socket snapd.seeded.service snapd.autoimport.service snapd.apparmor.service || true']
runcmd:
  - [systemctl, enable, --now, serial-getty@ttyS0.service]
  - [sh, -c, 'T="apt-daily.timer apt-daily-upgrade.timer motd-news.timer e2scrub_all.timer fstrim.timer"; timeout 20 systemctl stop \$T || pkill -9 snapd; systemctl mask \$T; systemctl reset-failed']
CLOUD
        printf 'instance-id: eval-%s-%s\nlocal-hostname: %s\n' "$n" "$(date +%s)" "$n" > "$d/meta-data"
        cat > "$d/network-config" <<'NET'
version: 2
ethernets:
  eth0:
    match:
      name: 'e*'
    dhcp4: true
    dhcp6: false
NET
        cloud-localds --network-config="$d/network-config" "$IMG/seed-$n.img.part" "$d/user-data" "$d/meta-data"
        mv "$IMG/seed-$n.img.part" "$IMG/seed-$n.img"
        rm -rf "$d"
    fi
}

wait_ssh() {  # $1 name, $2 timeout seconds
    local n=$1 t=${2:-240} i
    for ((i = 0; i < t; i += 3)); do
        is_running "$n" || { echo "vm.sh: $n died during boot; see $LOGS/$n.console" >&2; return 1; }
        if $(ssh_base "$n") "$EVAL_GUEST_USER@$EVAL_GUEST_HOST" true 2>/dev/null; then return 0; fi
        sleep 3
    done
    return 1
}

cmd_up() {
    local n=$1; check_name "$n"
    if is_running "$n"; then echo "$n already running (pid $(cat "$(pidfile "$n")"), ssh port $(guest_port "$n"))"; return 0; fi
    local bz=$EVAL_KBUILD/${KVER[$n]}/arch/x86/boot/bzImage
    [[ -s $bz ]] || die "kernel image missing: $bz (build it with kernels/kbuild.sh ${KVER[$n]})"
    [[ -r /dev/kvm && -w /dev/kvm ]] || die "/dev/kvm not accessible"
    if ss -ltn "sport = :$(guest_port "$n")" | grep -q LISTEN; then die "port $(guest_port "$n") already in use"; fi
    ensure_disk "$n"
    local cpus=${CPUS:-${NCPU[$n]}} mem=${MEMORY:-${NMEM[$n]}}
    rm -f "$(pidfile "$n")" "$RUN/$n.mon"
    qemu-system-x86_64 -name "$n" -accel kvm -cpu host -smp "$cpus" -m "$mem" \
        -display none -monitor "unix:$RUN/$n.mon,server,nowait" \
        -chardev "file,id=ser0,path=$LOGS/$n.console,append=on" -serial chardev:ser0 \
        -pidfile "$(pidfile "$n")" -daemonize \
        -kernel "$bz" -initrd "$IMG/cloud.cpio.gz" \
        -append "root=LABEL=cloudimg-rootfs rootfstype=ext4 rw rootwait console=ttyS0,115200n8 net.ifnames=0 lsm=landlock,yama,bpf,integrity panic=10${EVAL_APPEND:+ $EVAL_APPEND}" \
        -drive "file=$IMG/$n.qcow2,format=qcow2,if=virtio" \
        -drive "file=$IMG/seed-$n.img,format=raw,if=virtio,readonly=on" \
        -netdev "user,id=net0,hostfwd=tcp:$EVAL_GUEST_HOST:$(guest_port "$n")-:22" \
        -device virtio-net-pci,netdev=net0
    echo "$n: qemu pid $(cat "$(pidfile "$n")"), kernel ${KVER[$n]}, $cpus vCPUs, $mem, ssh $EVAL_GUEST_HOST:$(guest_port "$n"); waiting for ssh..."
    if [[ ${EVAL_WAIT:-1} == 0 ]]; then return 0; fi
    if wait_ssh "$n" "${EVAL_WAIT_SECS:-300}"; then
        # first boot: let cloud-init finish (runcmd masks snapd/apt timers) so the guest is quiet when `up` returns
        $(ssh_base "$n") "$EVAL_GUEST_USER@$EVAL_GUEST_HOST" 'timeout 150 cloud-init status --wait >/dev/null 2>&1; true' || true
        echo "$n: up ($($(ssh_base "$n") "$EVAL_GUEST_USER@$EVAL_GUEST_HOST" uname -r))"
    else die "$n did not become reachable by ssh; see $LOGS/$n.console"; fi
}

cmd_down() {
    local n=$1; check_name "$n"
    if ! is_running "$n"; then echo "$n not running"; rm -f "$(pidfile "$n")"; return 0; fi
    local pid i; pid=$(cat "$(pidfile "$n")")
    $(ssh_base "$n") "$EVAL_GUEST_USER@$EVAL_GUEST_HOST" 'sudo systemctl poweroff' >/dev/null 2>&1 || true
    for ((i = 0; i < 60; i++)); do [[ -d /proc/$pid ]] || break; sleep 1; done
    if [[ -d /proc/$pid ]]; then echo "$n: graceful poweroff timed out, killing pid $pid"; kill "$pid"; sleep 2; fi
    rm -f "$(pidfile "$n")" "$RUN/$n.mon"
    echo "$n: down"
}

cmd_status_one() {
    local n=$1
    if is_running "$n"; then
        local up=''
        up=$($(ssh_base "$n") "$EVAL_GUEST_USER@$EVAL_GUEST_HOST" 'uname -r; uptime -p' 2>/dev/null | tr '\n' ' ') || true
        printf '%-7s running pid=%s port=%s kernel=%s cpus=%s mem=%s | %s\n' "$n" "$(cat "$(pidfile "$n")")" "$(guest_port "$n")" "${KVER[$n]}" "${CPUS:-${NCPU[$n]}}" "${MEMORY:-${NMEM[$n]}}" "${up:-ssh not reachable (yet)}"
    else
        printf '%-7s stopped port=%s kernel=%s overlay=%s\n' "$n" "$(guest_port "$n")" "${KVER[$n]}" "$([[ -f $IMG/$n.qcow2 ]] && echo present || echo none)"
    fi
}

cmd_reset() {
    local n=$1; check_name "$n"
    is_running "$n" && die "$n is running; run '$0 down $n' first"
    rm -f "$IMG/$n.qcow2" "$IMG/seed-$n.img" "$SSHDIR/known_hosts.$n"
    echo "$n: overlay and seed deleted; next 'up' boots a fresh Ubuntu"
}

case "${1:-}" in
    keygen)  cmd_keygen ;;
    image)   cmd_image ;;
    up)      shift; cmd_up "${1:-}" ;;
    down)    shift; cmd_down "${1:-}" ;;
    reset)   shift; cmd_reset "${1:-}" ;;
    status)  shift; if [[ -n ${1:-} ]]; then check_name "$1"; cmd_status_one "$1"; else for n in $NAMES; do cmd_status_one "$n"; done; fi ;;
    list)    for n in $NAMES; do echo "$n $(guest_port "$n") ${KVER[$n]} ${NCPU[$n]} ${NMEM[$n]}"; done ;;
    console) shift; check_name "${1:-}"; exec tail -n "${LINES_N:-60}" -f "$LOGS/$1.console" ;;
    *)       sed -n '2,13p' "$0"; exit 2 ;;
esac

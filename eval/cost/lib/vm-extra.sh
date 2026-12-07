#!/usr/bin/env bash
# usage: vm-extra.sh up <guest> <bzImage> <tag> [extra kernel command line words]
#        vm-extra.sh down <guest> <tag>
# Boot an EXTRA kernel image (one that kernels/vm.sh does not know: 6.6.63, 6.6.66, 6.6.70, 6.14.11, 6.15.11, 6.17.13, patched kernels)
# on the overlay, seed and ssh port of an existing, currently stopped guest <guest> (create it once with `kernels/vm.sh up <guest>`
# and `kernels/vm.sh down <guest>`). Same qemu line as kernels/vm.sh; pid, monitor socket and console log are named after <tag>.
# While it runs, kernels/gssh and kernels/gscp reach it under the name <guest>. Stop it with `down` before using <guest> normally again.
set -euo pipefail
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
. "$here/../../env.sh"
mkdir -p "$EVAL_RUN" "$EVAL_LOGS"
case "${1:-}" in
 up)
  g=$2; bz=$3; tag=$4; extra=${5:-preempt=none}
  port=$(guest_port "$g")
  [ -s "$bz" ] || { echo "no kernel image: $bz" >&2; exit 1; }
  [ -f "$EVAL_IMAGES/$g.qcow2" ] && [ -f "$EVAL_IMAGES/seed-$g.img" ] || { echo "guest $g has no overlay/seed yet: kernels/vm.sh up $g; kernels/vm.sh down $g" >&2; exit 1; }
  pid=$(cat "$EVAL_RUN/$g.pid" 2>/dev/null || echo 0)
  if [ -d "/proc/$pid" ]; then echo "$g is running (kernels/vm.sh down $g first)" >&2; exit 1; fi
  qemu-system-x86_64 -name "$g-$tag" -accel kvm -cpu host -smp "${CPUS:-4}" -m "${MEMORY:-6G}" -display none \
    -monitor "unix:$EVAL_RUN/$tag.mon,server,nowait" \
    -chardev "file,id=ser0,path=$EVAL_LOGS/$tag.console,append=on" -serial chardev:ser0 -pidfile "$EVAL_RUN/$tag.pid" -daemonize \
    -kernel "$bz" -initrd "$EVAL_IMAGES/cloud.cpio.gz" \
    -append "root=LABEL=cloudimg-rootfs rootfstype=ext4 rw rootwait console=ttyS0,115200n8 net.ifnames=0 lsm=landlock,yama,bpf,integrity panic=10 $extra" \
    -drive "file=$EVAL_IMAGES/$g.qcow2,format=qcow2,if=virtio" -drive "file=$EVAL_IMAGES/seed-$g.img,format=raw,if=virtio,readonly=on" \
    -netdev "user,id=net0,hostfwd=tcp:$EVAL_GUEST_HOST:$port-:22" -device virtio-net-pci,netdev=net0
  for _ in $(seq 1 100); do "$EVAL_ROOT/kernels/gssh" "$g" true 2>/dev/null && break; sleep 3; done
  "$EVAL_ROOT/kernels/gssh" "$g" 'uname -r; cat /proc/cmdline | tr " " "\n" | tail -1'
  ;;
 down)
  g=$2; tag=$3
  "$EVAL_ROOT/kernels/gssh" "$g" 'sudo systemctl poweroff' >/dev/null 2>&1 || true
  pid=$(cat "$EVAL_RUN/$tag.pid"); for _ in $(seq 1 60); do [ -d "/proc/$pid" ] || break; sleep 1; done
  [ -d "/proc/$pid" ] && kill "$pid"; rm -f "$EVAL_RUN/$tag.pid"; echo down
  ;;
 *) sed -n '2,7p' "$0"; exit 2 ;;
esac

#!/usr/bin/env bash
# Boot a test kernel (default: the patched kernel, $HINTS_WORK/kernels/bzImage-v2) in a disposable QEMU.
#   run-vm.sh STAGE_DIR LOG [TIMEOUT_S]       (BZIMAGE=/path/to/bzImage selects another kernel)
# STAGE_DIR is copied to /tests in a BusyBox initramfs; /tests/guest.sh is run as root after /proc, /sys and
# /sys/fs/bpf are mounted. No network device, no port forwarding, no debug stub: nothing listens on the host.
# 2 vCPUs, 2 GiB, KVM. The guest reports pass/fail through QEMU's isa-debug-exit device (exit status 33 / 35).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
HINTS_WORK="${HINTS_WORK:-$EVAL_WORK/hints}"
stage=$(realpath "$1"); log=$2; tmo=${3:-300}
bz=${BZIMAGE:-$HINTS_WORK/kernels/bzImage-v2}
[[ -s $bz ]] || { echo "no $bz" >&2; exit 1; }
mkdir -p "$HINTS_WORK/tmp" "$HINTS_WORK/bin"

# helper binaries: the exit helper (static) and the initramfs packer (from the kernel tree, as in kernels/mkinitrd.sh)
[[ -x $HINTS_WORK/bin/vm-exit ]] || "$EVAL_HOST_CC" -O2 -static -o "$HINTS_WORK/bin/vm-exit" "$(dirname "${BASH_SOURCE[0]}")/vm-exit.c"
gic=$EVAL_RUN/gen_init_cpio
if [[ ! -x $gic ]]; then
    gic=$HINTS_WORK/bin/gen_init_cpio
    [[ -x $gic ]] || "$EVAL_HOST_CC" -O2 -o "$gic" "$EVAL_KSRC/linux-$EVAL_KVER_6_12/usr/gen_init_cpio.c"
fi

root=$(mktemp -d "$HINTS_WORK/tmp/root.XXXXXX"); trap 'rm -rf "$root"' EXIT
mkdir -p "$root"/{bin,dev,proc,sys,tmp,tests}
cp /usr/bin/busybox "$root/bin/busybox"; ln -s busybox "$root/bin/sh"
cp -r "$stage"/. "$root/tests/"
cp "$HINTS_WORK/bin/vm-exit" "$root/tests/vm-exit"
cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc; mount -t sysfs sysfs /sys
mkdir -p /sys/fs/bpf; mount -t bpf bpf /sys/fs/bpf
echo "HINTS-VM: kernel $(uname -r)"
cd /tests
if sh ./guest.sh; then echo HINTS_VM_PASS; sleep 2; /tests/vm-exit 0; else echo HINTS_VM_FAIL; sleep 2; /tests/vm-exit 1; fi
poweroff -f
INIT
chmod +x "$root/init"
printf 'dir /dev 0755 0 0\nnod /dev/console 0600 0 0 c 5 1\n' > "$root/devices.list"
"$gic" "$root/devices.list" > "$root/archive.cpio"; rm "$root/devices.list"
(cd "$root" && find . ! -name archive.cpio -print0 | cpio --null -o --format=newc --owner=0:0 --quiet) >> "$root/archive.cpio"
gzip -n -c "$root/archive.cpio" > "$root/initrd.gz"
set +e
timeout --foreground -k 5 "$tmo" qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 2G \
    -nographic -no-reboot -monitor none -net none -nodefaults -serial stdio \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -kernel "$bz" -initrd "$root/initrd.gz" \
    -append "console=ttyS0,115200n8 rdinit=/init panic=-1 loglevel=4" </dev/null 2>&1 | tee "$log"
st=${PIPESTATUS[0]}
echo "qemu exit status $st (33 = guest pass, 35 = guest fail)" | tee -a "$log"

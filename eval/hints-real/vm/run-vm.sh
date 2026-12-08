#!/usr/bin/env bash
# Boot the kernel with the hint channel in a disposable QEMU and run a stage in it.
#   run-vm.sh NAME STAGE_DIR [TIMEOUT_S]
# STAGE_DIR is copied to /tests of a BusyBox initramfs and /tests/guest.sh runs as root; dynamic executables named
# in STAGE_DIR/dynbins get their shared libraries copied in. The guest's /tests/out is written as a tar archive to a
# raw disk image and unpacked into $HINTS_REAL_WORK/raw/NAME/ (console log: console.log there). No network device,
# no port forwarding, no debug stub. Env: BZIMAGE (default $HINTS_REAL_KERNEL), SMP (2), MEM (4G), OUTSZ (512M).
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
name=$1 stage=$(realpath "$2") tmo=${3:-3600}
bz=${BZIMAGE:-${HINTS_REAL_KERNEL:-}}
[[ -s $bz ]] || { echo "run-vm.sh: set HINTS_REAL_KERNEL (bzImage of ePass-kernel linux-6.12-epass)" >&2; exit 1; }
w=$HINTS_REAL_WORK
mkdir -p "$w/tmp" "$w/bin"
[[ -x $w/bin/vm-exit ]] || "$EVAL_HOST_CC" -O2 -static -o "$w/bin/vm-exit" "$EVAL_ROOT/hints/vm/vm-exit.c"
gic=$EVAL_RUN/gen_init_cpio
if [[ ! -x $gic ]]; then
    gic=$w/bin/gen_init_cpio
    [[ -x $gic ]] || "$EVAL_HOST_CC" -O2 -o "$gic" "$EVAL_KSRC/linux-$EVAL_KVER_6_12/usr/gen_init_cpio.c"
fi
dst=$w/raw/$name; rm -rf "$dst"; mkdir -p "$dst"
root=$(mktemp -d "$w/tmp/root.XXXXXX"); img=$w/tmp/out-$name.img
trap 'rm -rf "$root" "$img"' EXIT
mkdir -p "$root"/{bin,dev,proc,sys,tmp,tests}
cp /usr/bin/busybox "$root/bin/busybox"; ln -s busybox "$root/bin/sh"
cp -r "$stage"/. "$root/tests/"
cp "$w/bin/vm-exit" "$root/tests/vm-exit"
if [[ -f $stage/dynbins ]]; then
    while read -r b; do
        [[ -n $b ]] || continue
        ldd "$stage/$b" | awk '/=> \//{print $3} /^\t\/lib/{print $1}' | while read -r lib; do
            mkdir -p "$root$(dirname "$lib")"; cp -L "$lib" "$root$lib"
        done
    done < "$stage/dynbins"
fi
cat > "$root/init" <<'INIT'
#!/bin/sh
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc; mount -t sysfs sysfs /sys
mkdir -p /sys/fs/bpf; mount -t bpf bpf /sys/fs/bpf
echo "HINTS-REAL-VM: kernel $(uname -r) policy $(cat /proc/sys/kernel/bpf_epass_policy 2>/dev/null)"
cd /tests
mkdir -p /tests/out
if sh ./guest.sh; then r=0; else r=1; fi
if [ -b /dev/vda ]; then tar cf /dev/vda -C /tests out; sync; fi
if [ $r = 0 ]; then echo HINTS_REAL_VM_PASS; sleep 1; /tests/vm-exit 0; else echo HINTS_REAL_VM_FAIL; sleep 1; /tests/vm-exit 1; fi
poweroff -f
INIT
chmod +x "$root/init"
printf 'dir /dev 0755 0 0\nnod /dev/console 0600 0 0 c 5 1\n' > "$root/devices.list"
"$gic" "$root/devices.list" > "$root/archive.cpio"; rm "$root/devices.list"
(cd "$root" && find . ! -name archive.cpio -print0 | cpio --null -o --format=newc --owner=0:0 --quiet) >> "$root/archive.cpio"
gzip -1 -n -c "$root/archive.cpio" > "$root/initrd.gz"
rm -f "$img"; truncate -s "${OUTSZ:-512M}" "$img"
set +e
timeout --foreground -k 5 "$tmo" qemu-system-x86_64 -accel kvm -cpu host -smp "${SMP:-2}" -m "${MEM:-4G}" \
    -nographic -no-reboot -monitor none -net none -nodefaults -serial stdio \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -kernel "$bz" -initrd "$root/initrd.gz" -drive "file=$img,format=raw,if=virtio" \
    -append "console=ttyS0,115200n8 rdinit=/init panic=-1 loglevel=4" </dev/null > "$dst/console.log" 2>&1
st=$?
set -e
echo "qemu exit status $st (33 = guest pass, 35 = guest fail)" >> "$dst/console.log"
tar xf "$img" -C "$dst" 2>/dev/null || echo "run-vm.sh: no output archive" >&2
tail -1 "$dst/console.log"

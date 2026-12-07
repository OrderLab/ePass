#!/usr/bin/env bash
# Build $EVAL_IMAGES/cloud.cpio.gz: a minimal static-busybox initramfs (finds LABEL=cloudimg-rootfs, mounts it, switch_root).
# Kernel-version independent (virtio and ext4 are built in), so one initramfs serves every guest kernel.
# Needs a statically linked busybox on the host (Debian/Ubuntu: busybox-static) and the kernel's usr/gen_init_cpio.c
# from $EVAL_KSRC/linux-$EVAL_KVER_6_12.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
out=$EVAL_IMAGES/cloud.cpio.gz
work=$EVAL_RUN/initrd-root; rm -rf "$work"; mkdir -p "$work"/{bin,dev,proc,sys,tmp,newroot,tests} "$EVAL_RUN" "$EVAL_IMAGES"
gic=$EVAL_RUN/gen_init_cpio
[ -x "$gic" ] || "$EVAL_HOST_CC" -O2 -o "$gic" "$EVAL_KSRC/linux-$EVAL_KVER_6_12/usr/gen_init_cpio.c"
bb=$(command -v busybox); file -L "$bb" | grep -Eq 'statically linked|static-pie linked'
cp "$bb" "$work/bin/busybox"; ln -s busybox "$work/bin/sh"
cat > "$work/init" <<'INIT'
#!/bin/sh
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
exec </dev/console >/dev/console 2>&1
mount -t proc proc /proc
mount -t sysfs sysfs /sys
count=0
while ! rootdev=$(findfs LABEL=cloudimg-rootfs 2>/dev/null); do
    count=$((count + 1))
    if [ "$count" -ge 30 ]; then
        echo 'initramfs: cloudimg-rootfs was not found; dropping to initramfs shell'
        exec sh
    fi
    sleep 1
done
mount -t ext4 -o rw "$rootdev" /newroot || exec sh
mount -o move /proc /newroot/proc
mount -o move /sys /newroot/sys
mount -o move /dev /newroot/dev
exec switch_root /newroot /sbin/init
INIT
chmod +x "$work/init"
printf 'dir /dev 0755 0 0\nnod /dev/console 0600 0 0 c 5 1\n' > "$work/devices.list"
"$gic" "$work/devices.list" > "$work/archive.cpio"
rm "$work/devices.list"
( cd "$work" && find . ! -name archive.cpio -print0 | cpio --null -o --format=newc --owner=0:0 --quiet ) >> "$work/archive.cpio"
gzip -n -c "$work/archive.cpio" > "$out"
rm -rf "$work"
ls -la "$out"

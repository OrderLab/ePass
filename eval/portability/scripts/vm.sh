#!/usr/bin/env bash
# Boot and stop one distribution-kernel guest from a cloud image (the guest runs the image's own kernel and bootloader).
#   vm.sh up <name>              create an overlay and a cloud-init seed, boot, wait for ssh
#   vm.sh down <name>            poweroff via ssh, then kill if still alive
#   vm.sh ssh <name> cmd...      run a command in the guest (user bpf)
#   vm.sh scp <name> files... dest   copy (a destination on the guest is written bpf@$EVAL_GUEST_HOST:path)
# <name> is an image name (u2004, d11, u2204, d12, u2404, d13; see README.md); its ssh port is EVAL_PORT_<name> from env.sh.
# One guest at a time. The guest key is EVAL_GUEST_KEY (made by kernels/vm.sh keygen).
set -u
. "$(dirname "${BASH_SOURCE[0]}")/../../env.sh"
IMG=${PORT_DIST_IMAGES:-$EVAL_DOWNLOADS/dist-images}
VMD=${PORT_VM_DIR:-$EVAL_WORK/portability/vm}
KEY=$EVAL_GUEST_KEY
SSHOPT="-i $KEY -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR"
[ -r "$KEY" ] && [ -r "$KEY.pub" ] || { echo "vm.sh: guest key $KEY(.pub) missing; run kernels/vm.sh keygen" >&2; exit 2; }
cmd=${1:?usage: vm.sh up|down|ssh|scp <name> ...}; shift
name=${1:?image name}; port=$(guest_port "$name") || exit 2
case $cmd in
up)
  mkdir -p "$VMD"
  for p in "$VMD"/*.pid; do [ -e "$p" ] && kill -0 "$(cat "$p")" 2>/dev/null && { echo "another guest of this suite is running: $p"; exit 3; }; done
  d=$VMD/$name; mkdir -p "$d"
  [ -s "$IMG/$name.base" ] || { echo "vm.sh: $IMG/$name.base missing; run portability/fetch.sh" >&2; exit 2; }
  rm -f "$d/disk.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "$IMG/$name.base" "$d/disk.qcow2" 12G
  pub=$(cat "$KEY.pub")
  cat > "$d/user-data" <<CLOUD
#cloud-config
hostname: port-$name
ssh_pwauth: false
users:
  - name: bpf
    groups: [adm, sudo]
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $pub
growpart: {mode: auto, devices: ['/']}
package_update: false
package_upgrade: false
runcmd:
  - [systemctl, enable, --now, serial-getty@ttyS0.service]
CLOUD
  printf 'instance-id: port-%s-%s\nlocal-hostname: port-%s\n' "$name" "$(date +%s)" "$name" > "$d/meta-data"
  cloud-localds "$d/seed.img" "$d/user-data" "$d/meta-data"
  qemu-system-x86_64 -accel kvm -cpu host -smp 2 -m 3G -display none -serial "file:$d/serial.log" \
     -drive "file=$d/disk.qcow2,format=qcow2,if=virtio" -drive "file=$d/seed.img,format=raw,if=virtio,readonly=on" \
     -netdev "user,id=n0,hostfwd=tcp:$EVAL_GUEST_HOST:$port-:22" -device virtio-net-pci,netdev=n0 \
     -pidfile "$d/qemu.pid" -daemonize -no-reboot
  cp "$d/qemu.pid" "$VMD/current.pid"
  for i in $(seq 1 120); do
     if ssh $SSHOPT -p "$port" "bpf@$EVAL_GUEST_HOST" true 2>/dev/null; then echo "up after ${i}x3s"; exit 0; fi
     sleep 3
  done
  echo "SSH timeout; see $d/serial.log"; exit 1 ;;
down)
  d=$VMD/$name
  pid=$(cat "$d/qemu.pid" 2>/dev/null)
  ssh $SSHOPT -p "$port" "bpf@$EVAL_GUEST_HOST" 'sudo poweroff' 2>/dev/null
  for i in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 1; done
  kill -0 "$pid" 2>/dev/null && { echo "killing $pid"; kill "$pid"; sleep 2; }
  kill -0 "$pid" 2>/dev/null && kill -9 "$pid"
  rm -f "$VMD/current.pid"; echo down ;;
ssh)  shift; ssh $SSHOPT -p "$port" "bpf@$EVAL_GUEST_HOST" "$@" ;;
scp)  shift; scp -q $SSHOPT -P "$port" "$@" ;;
*) echo "vm.sh: unknown command $cmd" >&2; exit 2 ;;
esac

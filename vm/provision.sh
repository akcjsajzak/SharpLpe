#!/bin/bash
# Provision the deliberately-vulnerable Windows 10 LTSC 2021 test VM.
#
# Boots the original (known-good) win10_unattended.iso and overrides its baked-in
# answer file with this project's autounattend via a FLOPPY (Windows Setup searches
# A: before any CD/DVD). The floppy also carries seed.ps1.
set -e
NAME="VULN1"
# Remastered LTSC 2021 ISO with autounattend.xml + seed.ps1 baked in (mkisofs -udf).
ISO="/home/bertrand/privesc/vm/win10_vuln.iso"
DISK="/var/lib/libvirt/images/${NAME}.qcow2"

if ! virsh -c qemu:///system dominfo "$NAME" >/dev/null 2>&1; then
  if [ ! -f "$DISK" ]; then
    sudo qemu-img create -f qcow2 "$DISK" 40G
  fi
  virt-install \
    --connect qemu:///system \
    --name "$NAME" \
    --memory 4096 \
    --vcpus 4 \
    --os-variant win10 \
    --disk "path=$DISK,bus=sata" \
    --cdrom "$ISO" \
    --network network=default,model=e1000 \
    --graphics spice \
    --video qxl \
    --boot cdrom,hd \
    --noautoconsole
else
  echo "$NAME already defined; skipping."
fi

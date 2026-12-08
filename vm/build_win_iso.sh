#!/bin/bash
# Rebuild win10_vuln.iso: extract the base Windows ISO, bake in this project's
# autounattend.xml + seed.ps1, and rebuild with mkisofs-style -udf (the method
# proven for Windows 10 IoT Enterprise LTSC 2021).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC_ISO="/home/bertrand/Downloads/win10_unattended.iso"
OUT_ISO="$HERE/win10_vuln.iso"
BUILD="$HERE/.build_extract"

echo "[*] extracting $SRC_ISO ..."
rm -rf "$BUILD"; mkdir -p "$BUILD"
7z x -y -o"$BUILD" "$SRC_ISO" >/dev/null 2>&1
rm -rf "$BUILD/[BOOT]" "$BUILD/boot.catalog"

echo "[*] baking autounattend.xml + seed.ps1 ..."
cp "$HERE/autounattend.xml" "$BUILD/autounattend.xml"
cp "$HERE/seed.ps1" "$BUILD/seed.ps1"

echo "[*] rebuilding ISO (mkisofs -udf) ..."
genisoimage \
  -b boot/etfsboot.com \
  -boot-load-size 8 \
  -c boot/boot.catalog \
  -no-emul-boot \
  -iso-level 4 \
  -J -joliet-long -relaxed-filenames \
  -udf \
  -allow-limited-size \
  -V "CCCOMA_X64FRE_EN-US_DV9" \
  -o "$OUT_ISO" \
  "$BUILD"

echo "[*] wrote $OUT_ISO"
ls -la "$OUT_ISO"

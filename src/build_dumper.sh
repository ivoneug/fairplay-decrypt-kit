#!/bin/sh
# Build the minimal FairPlay dumper (armv4t dylib) used to dump decrypted
# Mach-O slices from memory on an older jailbroken iOS device.
#
# Why armv4t and why a stub libSystem:
#   - The stock macOS `ld` refuses to link an armv6 dylib, so we target armv4t
#     (a strict subset that runs fine on armv6 devices).
#   - `ld -dylib` insists the dylib link against libSystem, which the modern
#     macOS toolchain no longer provides for these targets. The prebuilt
#     stub_libsystem.dylib in this directory satisfies that check; it is an
#     empty 4096-byte stub (Mach header + load commands, no code) and cannot
#     be regenerated with the current toolchain, so it ships as an artifact.
#
# The "building for macOS" linker warning is expected and harmless.
#
# Usage:
#   ./src/build_dumper.sh [OUTPUT_PATH]
#
# Defaults to ./src/dd4.dylib. Requires: clang, ld (Xcode command line tools).
set -e

HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$HERE/dd_min.c"
STUB="$HERE/stub_libsystem.dylib"
OUT="${1:-$HERE/dd4.dylib}"

[ -f "$SRC" ]  || { echo "missing source: $SRC"  >&2; exit 1; }
[ -f "$STUB" ] || { echo "missing stub:   $STUB" >&2; exit 1; }
command -v clang >/dev/null 2>&1 || { echo "clang not found (Xcode command line tools required)" >&2; exit 1; }
command -v ld    >/dev/null 2>&1 || { echo "ld not found (Xcode command line tools required)"    >&2; exit 1; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
OBJ="$WORK/dd_min_arm.o"

echo "compiling $SRC -> $OBJ (arm, no stack protector)"
clang -arch arm -c "$SRC" -o "$OBJ" -fno-stack-protector

echo "linking $OUT (armv4t dylib + stub libSystem)"
ld -dylib -arch armv4t -o "$OUT" "$OBJ" "$STUB" -undefined dynamic_lookup

# Verify the result is a 32-bit ARM dylib (magic 0xFEEDFACE, cputype 12, subtype 5).
python3 - "$OUT" <<'PY'
import struct, sys
p = sys.argv[1]
with open(p, 'rb') as f:
    magic, cputype, subtype = struct.unpack('<3I', f.read(12))
if (magic, cputype, subtype) != (0xFEEDFACE, 12, 5):
    sys.exit(f'unexpected header in {p}: {magic:#x} {cputype}/{subtype} (want 0xfeedface 12/5)')
import os
print(f'built {p} ({os.path.getsize(p)} bytes, armv4t)')
PY
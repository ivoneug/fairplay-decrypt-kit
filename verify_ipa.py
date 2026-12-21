"""Validate one or more .ipa files (no manifest required).

For each .ipa: check zip CRCs, exactly one Payload/*.app, Info.plist present
and parseable, the main executable present and executable (+x), and report the
cryptid of every Mach-O slice of the executable (0 = decrypted, 1 = encrypted).

Usage:
  python3 -I verify_ipa.py path/to/one.ipa
  python3 -I verify_ipa.py path/to/dir        # every .ipa under the dir
  python3 -I verify_ipa.py a.ipa b.ipa ...

Exit code is 0 if every ipa is clean, 1 if any problem was found.
"""
import os
import plistlib
import stat
import struct
import sys
import zipfile

FAT_MAGIC = 0xCAFEBABE
MH_MAGIC = 0xFEEDFACE
MH_CIGAM_64 = 0xFEEDFACF
LC_ENCRYPTION_INFO = 0x21
CPU_ARM = 12
ARM_SUBTYPES = {5: 'armv4t', 6: 'armv6', 7: 'armv7', 9: 'armv7', 11: 'armv7s'}


def slice_cryptid(data, off):
    magic = struct.unpack_from('<I', data, off)[0]
    if magic not in (MH_MAGIC, MH_CIGAM_64):
        return None
    is64 = magic == MH_CIGAM_64
    ncmds, sizeofcmds = struct.unpack_from('<2I', data, off + (16 if is64 else 12))
    p = off + (32 if is64 else 28)
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<2I', data, p)
        if cmd == LC_ENCRYPTION_INFO:
            return struct.unpack_from('<5I', data, p)[4]
        p += size
    return None


def slices(data):
    if struct.unpack_from('>I', data, 0)[0] == FAT_MAGIC:
        n = struct.unpack_from('>I', data, 4)[0]
        out = []
        for i in range(n):
            cputype, subtype, off, size, _ = struct.unpack_from('>5I', data, 8 + i * 20)
            name = f'arm{ARM_SUBTYPES.get(subtype & 0xFF, subtype & 0xFF)}' \
                   if cputype == CPU_ARM else f'cpu{cputype}'
            out.append((name, slice_cryptid(data, off)))
        return out
    return [('thin', slice_cryptid(data, 0))]


def check_ipa(path):
    problems = []
    with zipfile.ZipFile(path) as zf:
        broken = zf.testzip()
        if broken:
            problems.append(f'CRC error in {broken}')
        names = zf.namelist()
        apps = {n.split('/')[1] for n in names if n.startswith('Payload/') and n.count('/') >= 2}
        if len(apps) != 1:
            problems.append(f'expected one .app, found {sorted(apps)}')
            return problems
        app = apps.pop()
        prefix = f'Payload/{app}/'
        try:
            info = plistlib.loads(zf.read(prefix + 'Info.plist'))
        except KeyError:
            problems.append('Info.plist missing')
            return problems
        except Exception as e:
            problems.append(f'Info.plist unreadable: {e}')
            return problems
        exe = info.get('CFBundleExecutable')
        if not exe:
            problems.append('CFBundleExecutable missing from Info.plist')
            return problems
        exe_entry = prefix + exe
        if exe_entry not in names:
            problems.append(f'executable {exe_entry} missing')
            return problems
        zi = zf.getinfo(exe_entry)
        mode = (zi.external_attr >> 16) & 0o777
        if not (mode & stat.S_IXUSR):
            problems.append(f'executable not executable (mode {mode:o})')
        data = zf.read(exe_entry)
        sl = slices(data)
        if any(c == 1 for _, c in sl):
            problems.append(f'executable still encrypted: {sl}')
        enc = ', '.join(f'{a}:cryptid={c}' for a, c in sl)
        print(f'  OK  {os.path.basename(path)}  app={app} exe={exe} [{enc}]')
    return problems


def collect(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    if f.endswith('.ipa'):
                        out.append(os.path.join(root, f))
        elif p.endswith('.ipa'):
            out.append(p)
        else:
            print(f'skipping (not a .ipa or dir): {p}')
    return out


def main():
    paths = collect(sys.argv[1:])
    if not paths:
        print('no .ipa files given')
        return 1
    bad = 0
    for p in paths:
        problems = check_ipa(p)
        if problems:
            bad += 1
            print(f'  FAIL {os.path.basename(p)}')
            for pr in problems:
                print(f'        - {pr}')
    print(f'{len(paths)} checked, {bad} with problems')
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
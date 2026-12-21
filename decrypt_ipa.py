"""Decrypt one FairPlay-encrypted iOS app on a jailbroken device and repackage it.

This is the generic, device-agnostic version of the pipeline described in the
article "Decrypting FairPlay-Protected iOS Binaries On-Device" at
https://ivon.dev/blog/fairplay-decryption-on-device/. It does not depend on any
personal archive, manifest or inventory: you point it at one encrypted .ipa and
one reachable device.

Personal archival use only. Only run this against apps, accounts and devices
that you own. See the disclaimer in the article.

Required inputs:
  --ipa        path to the encrypted .ipa (the app as it exists on the device)
  --uuid       the app's installation UUID (folder under /var/mobile/Applications)
  --app-dir    the .app bundle name inside that folder (e.g. Foo.app)
  --executable the main executable name inside the .app bundle (e.g. Foo)

Optional:
  --ssh-config path to an ssh config (default: ./ssh/config), --host ssh host
               alias (default: ipod). The device must be reachable via this ssh.
  --device-path  override the full on-device executable path (default derived
                 from /var/mobile/Applications/<uuid>/<app-dir>/<executable>)
  --out        output .ipa path (default: <ipa>.decrypted.ipa next to the input)
  --dumper     prebuilt dumper dylib to use (default: build src/dd4.dylib)
  --ldid       path to ldid (default: ldid on PATH)
  --dry-run    print the plan, touch nothing
  --keep-probe keep /tmp/dd_* on the device after success
  --force      override the "already plaintext" guard

Pipeline:
  1. build src/dd4.dylib once (minimal dumpdecrypted for armv4t; stock ld + stub);
  2. on the device: probe copy of the executable in /tmp/dd_<name>, run it with
     DYLD_INSERT_LIBRARIES — the dylib constructor dumps the file with the
     decrypted slice taken from RAM (cryptid zeroed), then _exit()s before main;
     if the probe copy cannot load, retry running the executable in place;
  3. scp the dump back, extract the armv6 slice, verify cryptid 0;
  4. ad-hoc sign with ldid -S;
  5. rebuild the .ipa from the encrypted original: replace executable + Info.plist
     (SignerIdentity added), drop SC_Info/, _CodeSignature/, CodeResources,
     ResourceRules.plist; every other entry copied byte-for-byte.

Safety note: reading a main binary whose flash block is corrupted can hang or
reboot the device. If an app misbehaves, stop and do not retry blindly.
"""
import argparse
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC_DIR = os.path.join(HERE, 'src')
DUMPER_SRC = os.path.join(SRC_DIR, 'dd_min.c')
BUILD_SCRIPT = os.path.join(SRC_DIR, 'build_dumper.sh')
DUMPER = os.path.join(SRC_DIR, 'dd4.dylib')

FAT_MAGIC = 0xCAFEBABE
MH_MAGIC = 0xFEEDFACE
LC_ENCRYPTION_INFO = 0x21
CPU_ARM = 12
ARM_SUBTYPES = {5: 'armv4t', 6: 'armv6', 7: 'armv7', 9: 'armv7', 11: 'armv7s'}
ARMV6 = (CPU_ARM, 6)
SIGNER = 'Apple iPhone OS Application Signing'

RE_SAFE_NAME = re.compile(r'^[A-Za-z0-9._-]+$')
RE_PATH = re.compile(r'^[A-Za-z0-9._/-]+$')
RE_UUID = re.compile(r'^[0-9A-Fa-f-]+$')


def safe(s):
    return re.sub(r'[^A-Za-z0-9._-]+', '_', s).strip('_') or 'app'


def run(cmd, timeout=120, **kw):
    p = subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)
    if p.returncode != 0:
        err = p.stderr.decode(errors='replace').strip()
        raise SystemExit(f'command failed: {" ".join(cmd)}\n{err}')
    return p


def ssh(ssh_cfg, host, script, timeout=600):
    p = subprocess.run(['ssh', '-F', ssh_cfg, host, 'sh', '-s'],
                       input=script.encode(), capture_output=True, timeout=timeout)
    out = p.stdout.decode(errors='replace')
    if p.returncode != 0:
        err = p.stderr.decode(errors='replace').strip()
        raise SystemExit(f'ssh failed ({p.returncode}): {err}')
    return out


def scp_push(ssh_cfg, host, local, remote):
    run(['scp', '-F', ssh_cfg, '-O', local, f'{host}:{remote}'], timeout=900)


def scp_pull(ssh_cfg, host, remote, local):
    run(['scp', '-F', ssh_cfg, '-O', f'{host}:{remote}', local], timeout=900)


def arch_name(cputype, subtype):
    if cputype != CPU_ARM:
        return f'cpu{cputype}'
    return ARM_SUBTYPES.get(subtype & 0xFF, f'arm/{subtype & 0xFF}')


def slice_cryptid(data, off):
    """cryptid of the 32-bit Mach-O at off, or None if no LC_ENCRYPTION_INFO."""
    magic, cputype, subtype, _, ncmds, _, _ = struct.unpack_from('<7I', data, off)
    if magic != MH_MAGIC:
        return None
    p = off + 28
    for _ in range(ncmds):
        cmd, size = struct.unpack_from('<2I', data, p)
        if cmd == LC_ENCRYPTION_INFO:
            return struct.unpack_from('<5I', data, p)[4]
        p += size
    return None


def slices(data):
    """[(arch, offset, size, cryptid)] for every slice of a fat or thin Mach-O."""
    if struct.unpack_from('>I', data, 0)[0] == FAT_MAGIC:
        n = struct.unpack_from('>I', data, 4)[0]
        out = []
        for i in range(n):
            cputype, subtype, off, size, _ = struct.unpack_from('>5I', data, 8 + i * 20)
            out.append((arch_name(cputype, subtype), off, size, slice_cryptid(data, off)))
        return out
    magic, cputype, subtype = struct.unpack_from('<3I', data, 0)
    return [(arch_name(cputype, subtype), 0, len(data), slice_cryptid(data, 0))]


def build_dumper(out):
    """Compile the minimal dumper via src/build_dumper.sh."""
    run(['sh', BUILD_SCRIPT, out], timeout=180)
    print(f'dumper built: {out} ({os.path.getsize(out)} bytes)')


def with_signer_identity(plist_bytes):
    fmt = plistlib.FMT_BINARY if plist_bytes.startswith(b'bplist') else plistlib.FMT_XML
    try:
        d = plistlib.loads(plist_bytes)
    except Exception as e:
        raise SystemExit(f'Info.plist is not a readable plist: {e}')
    d['SignerIdentity'] = SIGNER
    return plistlib.dumps(d, fmt=fmt)


def repack(src_ipa, dst_ipa, app, executable, exe_bytes):
    """Rebuild the ipa from the encrypted original, preserving every other entry
    byte-for-byte (symlinks, metadata, permissions)."""
    prefix = f'Payload/{app}/'
    exe_entry = prefix + executable
    plist_entry = prefix + 'Info.plist'
    drop = (prefix + 'CodeResources', prefix + 'ResourceRules.plist')
    part = dst_ipa + '.part'
    with zipfile.ZipFile(src_ipa) as zin, \
            zipfile.ZipFile(part, 'w', zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
        names = zin.namelist()
        for need in (exe_entry, plist_entry):
            if need not in names:
                raise SystemExit(f'{need} not found in {os.path.basename(src_ipa)}')
        for zi in zin.infolist():
            name = zi.filename
            if name.startswith(prefix) and (
                    name.startswith(prefix + 'SC_Info/')
                    or name.startswith(prefix + '_CodeSignature/')
                    or name in drop):
                continue
            data = zin.read(name)
            if name == plist_entry:
                data = with_signer_identity(data)
            elif name == exe_entry:
                data = exe_bytes
            nzi = zipfile.ZipInfo(name, date_time=zi.date_time)
            nzi.create_system = zi.create_system
            nzi.external_attr = zi.external_attr
            nzi.internal_attr = zi.internal_attr
            nzi.compress_type = zi.compress_type
            zout.writestr(nzi, data)
    os.replace(part, dst_ipa)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--ipa', required=True, help='path to the encrypted .ipa')
    ap.add_argument('--uuid', help='installation UUID under /var/mobile/Applications')
    ap.add_argument('--app-dir', help='.app bundle name inside that folder')
    ap.add_argument('--executable', help='main executable name inside the .app')
    ap.add_argument('--device-path', help='override full on-device executable path')
    ap.add_argument('--ssh-config', default=os.path.join(HERE, 'ssh', 'config'))
    ap.add_argument('--host', default='ipod')
    ap.add_argument('--out', help='output .ipa (default: <ipa>.decrypted.ipa)')
    ap.add_argument('--dumper', default=DUMPER, help='dumper dylib to use')
    ap.add_argument('--ldid', default='ldid', help='path to ldid')
    ap.add_argument('--dry-run', action='store_true', help='show the plan, touch nothing')
    ap.add_argument('--keep-probe', action='store_true', help='keep /tmp/dd_* on the device')
    ap.add_argument('--force', action='store_true', help='override the plaintext guard')
    args = ap.parse_args(argv)

    src_ipa = os.path.abspath(args.ipa)
    if not os.path.isfile(src_ipa):
        raise SystemExit(f'encrypted ipa not found: {src_ipa}')
    dst_ipa = os.path.abspath(args.out) if args.out else \
        src_ipa[:-4] + '.decrypted.ipa' if src_ipa.endswith('.ipa') else src_ipa + '.decrypted.ipa'

    # locate the single .app bundle inside the ipa
    with zipfile.ZipFile(src_ipa) as zf:
        apps = {n.split('/')[1] for n in zf.namelist()
                if n.startswith('Payload/') and n.count('/') >= 2}
    if len(apps) != 1:
        raise SystemExit(f'expected exactly one .app in {src_ipa}, found {sorted(apps)}')
    app = apps.pop()
    prefix = f'Payload/{app}/'
    exe_entries = [n for n in zipfile.ZipFile(src_ipa).namelist()
                   if n.startswith(prefix) and '/' not in n[len(prefix):]]
    # executable name: prefer the one the device path implies; else guess from Info.plist
    exe_name = args.executable
    if not exe_name:
        raise SystemExit('--executable is required (the main binary name inside the .app)')
    if not RE_SAFE_NAME.match(exe_name):
        raise SystemExit(f'invalid --executable {exe_name!r}')

    # on-device executable path
    if args.device_path:
        device_src = args.device_path
    else:
        if not (args.uuid and args.app_dir):
            raise SystemExit('provide --uuid and --app-dir (or --device-path)')
        if not RE_UUID.match(args.uuid):
            raise SystemExit(f'invalid --uuid {args.uuid!r}')
        if not RE_PATH.match(args.app_dir):
            raise SystemExit(f'invalid --app-dir {args.app_dir!r}')
        device_src = f'/var/mobile/Applications/{args.uuid}/{args.app_dir}/{exe_name}'
    probe = f'/tmp/dd_{safe(app)}'

    # read the encrypted executable from the ipa: size + whether armv6 is encrypted
    exe_entry = prefix + exe_name
    with zipfile.ZipFile(src_ipa) as zf:
        if exe_entry not in zf.namelist():
            raise SystemExit(f'{exe_entry} not found in the ipa')
        exe_data = zf.read(exe_entry)
    exe_size = len(exe_data)
    enc = slices(exe_data)
    armv6_entry = next((e for e in enc if e[0] == 'armv6'), None)
    armv6_encrypted = bool(armv6_entry and armv6_entry[3])
    print('encrypted ipa slices: ' +
          ', '.join(f'{a} cryptid={c}' for a, _, _, c in enc))
    if not armv6_encrypted and not args.force:
        raise SystemExit('REFUSED: the armv6 slice is not FairPlay encrypted '
                         '(no cryptid=1) — the binary is already usable; '
                         'pass --force to override')

    ldid = args.ldid if (os.pathsep and os.path.isfile(args.ldid)) else shutil.which(args.ldid)
    if not ldid:
        raise SystemExit(f'ldid not found ({args.ldid}) — install ldid and/or pass --ldid')

    if args.dry_run:
        print(f'source ipa:    {src_ipa} ({exe_size} byte executable, armv6 '
              f'{"encrypted" if armv6_encrypted else "plaintext"})')
        print(f'app:           {app}, executable {exe_name}')
        print(f'device path:   {device_src}')
        print(f'probe dir:     {probe}')
        print(f'dumper:        {args.dumper} ({"exists" if os.path.exists(args.dumper) else "would build"})')
        print(f'ldid:          {ldid}')
        print(f'output ipa:    {dst_ipa}')
        print('dry run only — nothing touched')
        return 0

    if not os.path.isfile(args.dumper):
        build_dumper(args.dumper)

    need_k = exe_size * 2 // 1024 + 1024  # probe copy + dump ~ 2x, plus 2 MB margin
    work = tempfile.mkdtemp(prefix=f'decrypt_{safe(app)}_')
    print(f'workdir: {work}')
    try:
        # 1. setup probe dir, space check, probe copy of the executable
        out = ssh(args.ssh_config, args.host, f'''
P="{probe}"
rm -rf "$P"
mkdir -p "$P" || {{ echo SETUP_FAIL; exit 0; }}
set -- $(df -k /tmp | tail -1)
case "$4" in
''|*[!0-9]*) echo SPACE_CHECK_UNAVAILABLE ;;
*) if [ "$4" -lt "{need_k}" ]; then echo SPACE_FAIL "$4"; exit 0; fi ;;
esac
cp "{device_src}" "$P/{exe_name}" || {{ echo COPY_FAIL; exit 0; }}
chmod +x "$P/{exe_name}" || {{ echo CHMOD_FAIL; exit 0; }}
echo SETUP_OK
''', timeout=120)
        if 'SETUP_OK' not in out:
            raise SystemExit(f'device setup failed: {out.strip()}')
        print(f'device: probe copy ready at {probe} ({exe_size} bytes)')

        # 2. push the dumper
        scp_push(args.ssh_config, args.host, args.dumper, f'{probe}/dd4.dylib')

        # 3. run the probe copy with the dumper injected; fall back to running in place
        out = ssh(args.ssh_config, args.host, f'''
P="{probe}"
cd "$P" || {{ echo CD_FAIL; exit 0; }}
DYLD_INSERT_LIBRARIES="$P/dd4.dylib" "./{exe_name}" >run1.log 2>&1
TIER=probe
if [ ! -f "$P/{exe_name}.decrypted" ]; then
  DYLD_INSERT_LIBRARIES="$P/dd4.dylib" "{device_src}" >run2.log 2>&1
  TIER=inplace
fi
if [ -f "$P/{exe_name}.decrypted" ]; then
  echo DUMP_OK "$TIER"
else
  echo DUMP_MISSING
  ls -la "$P"
fi
''', timeout=900)
        dump_line = next((l for l in out.splitlines() if l.startswith('DUMP_OK')), None)
        if not dump_line:
            raise SystemExit(f'no dump produced (is the binary FairPlay-encrypted?):\n{out}')
        print(f'dump ok via {dump_line.split()[1]} tier')

        # 4. pull the dump back; dd_min.c copies the whole file, so the dump
        #    matches the on-disk executable's size
        dump_local = os.path.join(work, exe_name + '.decrypted')
        scp_pull(args.ssh_config, args.host, f'{probe}/{exe_name}.decrypted', dump_local)
        with open(dump_local, 'rb') as f:
            data = f.read()
        if len(data) != exe_size:
            raise SystemExit(f'dump size mismatch: {len(data)} != {exe_size} (on-disk size)')

        # 5. extract + verify the armv6 slice
        info = slices(data)
        print('dump slices: ' + ', '.join(f'{a} cryptid={c}' for a, _, _, c in info))
        entry = next((e for e in info if e[0] == 'armv6'), None)
        if entry is None:
            raise SystemExit('no armv6 slice in the dump — nothing usable on this device')
        arch, off, size, cryptid = entry
        thin = data[off:off + size]
        magic, cputype, subtype = struct.unpack_from('<3I', thin, 0)
        if magic != MH_MAGIC or (cputype, subtype) != ARMV6:
            raise SystemExit(f'armv6 slice has unexpected header: {magic:#x} {cputype}/{subtype}')
        if cryptid != 0:
            raise SystemExit(f'armv6 slice cryptid is {cryptid}, expected 0 — dump incomplete')
        thin_path = os.path.join(work, exe_name + '.armv6')
        with open(thin_path, 'wb') as f:
            f.write(thin)
        os.chmod(thin_path, 0o755)
        print(f'armv6 slice: {len(thin)} bytes, cryptid 0')

        # 6. ad-hoc sign
        run([ldid, '-S', thin_path])
        with open(thin_path, 'rb') as f:
            exe_bytes = f.read()
        print(f'ad-hoc signed with {ldid}')

        # 7. repackage
        os.makedirs(os.path.dirname(dst_ipa) or '.', exist_ok=True)
        repack(src_ipa, dst_ipa, app, exe_name, exe_bytes)
        print(f'decrypted ipa: {dst_ipa} ({os.path.getsize(dst_ipa)} bytes)')

        if not args.keep_probe:
            ssh(args.ssh_config, args.host, f'rm -rf "{probe}"', timeout=60)
            print(f'device: {probe} removed')
        print('DONE')
    except SystemExit:
        print(f'FAILED — workdir kept for inspection: {work}', file=sys.stderr)
        if not args.keep_probe:
            print(f'device probe dir kept: {probe} (remove with: '
                  f'ssh -F {args.ssh_config} {args.host} "rm -rf {probe}")', file=sys.stderr)
        raise
    else:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
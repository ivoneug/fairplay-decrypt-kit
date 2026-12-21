# FairPlay IPA Decryption Kit

A self-contained toolkit that reproduces the method described in the article
[Decrypting FairPlay-Protected iOS Binaries On-Device](https://ivon.dev/blog/fairplay-decryption-on-device/):
dumping the decrypted
Mach-O slice of a FairPlay-encrypted iOS executable **from the memory of a
jailbroken device you own**, then thinning, re-signing and repackaging it into
a standalone `.ipa` that no longer depends on the original Apple ID or device.

> **Educational / archival use only.** This is for apps, accounts and devices
> that belong to **you**. Do not use it to circumvent protection on software you
> do not own, and never redistribute commercial apps. Read the disclaimer at the
> top of [the article](https://ivon.dev/blog/fairplay-decryption-on-device/) first.

The technique depends on a jailbroken device whose keys live only on that
device — there is no offline decryption. See
[the article](https://ivon.dev/blog/fairplay-decryption-on-device/) for why the obvious
approaches (offline FairPlay, `gdb` + Crackulous, attaching to a live process)
fail and why in-process injection into a probe copy wins.

---

## What's in this repo

```
fairplay-decrypt-kit/
├── README.md                  you are here
├── decrypt_ipa.py             generic pipeline: one encrypted .ipa -> decrypted .ipa
├── verify_ipa.py              validate one or more .ipa files (no manifest needed)
├── src/
│   ├── dd_min.c               minimal FairPlay dumper source (dylib constructor)
│   ├── stub_libsystem.dylib   prebuilt empty armv4t stub libSystem (see below)
│   └── build_dumper.sh        reproducible recipe: dd_min.c -> armv4t dylib
└── ssh/
    └── config.example         template for reaching the device over ssh
```

## Prerequisites

- **macOS** with Xcode command line tools (`clang`, `ld`). The stock linker is
  required; it is the one that refuses armv6 and forces the armv4t trick.
- **`ldid`** for ad-hoc signing (`brew install ldid`, or pass `--ldid`).
- A **jailbroken iOS device** (the article's case study is iOS 3.1.3 on an iPod
  touch, armv6) reachable over ssh, with the app installed and its main
  executable FairPlay-encrypted.
- Python 3 (standard library only — no third-party packages).

## 1. Set up ssh access to the device

```sh
mkdir -p ssh
cp ssh/config.example ssh/config
# edit ssh/config: HostName/Port/User/IdentityFile to match your device
chmod 600 ssh/config ssh/device_rsa
ssh -F ssh/config ipod 'id'        # should print uid=0(...) if you log in as root
```

Old OpenSSH on iOS 3 may lack SFTP, so the pipeline uses `scp -O`. The
`+ssh-rsa` algorithm flags are needed because modern clients disable SHA-1 ssh-rsa
by default. `ssh/config` and any private keys are git-ignored — keep them out of
the repository.

## 2. Build the dumper

```sh
./src/build_dumper.sh            # produces src/dd4.dylib (armv4t)
```

Why armv4t and why a stub: the stock `ld` refuses to link an armv6 dylib, so we
target armv4t (a subset that runs on armv6 devices). `ld -dylib` insists on
linking against libSystem, which the modern toolchain no longer provides for
these targets — `src/stub_libsystem.dylib` is an empty 4096-byte stub
(Mach header + load commands, no code) that satisfies that check. **It cannot be
regenerated with the current toolchain, so it ships as a prebuilt artifact.**
The `building for macOS` linker warning is expected and harmless.

## 3. Decrypt an app

Point the script at one encrypted `.ipa` and the app's location on the device.
You need the installation UUID, the `.app` folder name, and the executable name
(all visible under `/var/mobile/Applications/<UUID>/`):

```sh
python3 -I decrypt_ipa.py \
  --ipa path/to/encrypted.ipa \
  --uuid XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX \
  --app-dir MyApp.app \
  --executable MyApp \
  --dry-run                # first: print the plan, touch nothing
```

Then drop `--dry-run` to run it for real. The script will:

1. build `src/dd4.dylib` if not already present;
2. make a probe copy of the executable in `/tmp/dd_<app>` on the device and run
   it with `DYLD_INSERT_LIBRARIES` — the dumper's constructor writes the file
   with the decrypted slice taken from RAM (cryptid zeroed), then exits before
   `main()`; if the probe copy can't load, it retries in place;
3. pull the dump back, extract the **armv6** slice, verify `cryptid == 0`;
4. ad-hoc sign it with `ldid -S`;
5. rebuild the `.ipa` from the encrypted original — replace the executable, add
   `SignerIdentity` to `Info.plist`, drop `SC_Info/`, `_CodeSignature/`,
   `CodeResources`, `ResourceRules.plist`, keep every other entry byte-for-byte
   (including `iTunesMetadata.plist` / `iTunesArtwork` if present);
6. remove the probe directory from the device.

Useful flags: `--out` (output path, default `<ipa>.decrypted.ipa`),
`--ssh-config` / `--host` (default `./ssh/config` / `ipod`), `--device-path`
(override the on-device executable path), `--ldid`, `--keep-probe`, `--force`
(override the "already plaintext" guard).

The script refuses to run when the armv6 slice is **not** FairPlay-encrypted
(`cryptid != 1`) — there is nothing to decrypt — unless you pass `--force`.

## 4. Verify the result

```sh
python3 -I verify_ipa.py path/to/decrypted.ipa
# or every .ipa under a directory:
python3 -I verify_ipa.py ./out
```

It checks zip CRCs, a single `Payload/*.app`, a parseable `Info.plist`, the
executable present and `+x`, and reports the cryptid of each Mach-O slice
(`0`/`None` = usable, `1` = still encrypted). Exit code is 0 if everything is
clean.

## Safety

- **Reading a main binary whose flash block is corrupted can hang or reboot the
  device.** If an app misbehaves, stop; do not retry blindly.
- Keep the device charging and avoid destructive operations (no restore, no
  uninstall). The pipeline only creates and later removes its own `/tmp/dd_*`
  probe directory; it never modifies the installed app.
- Work only with content you own.
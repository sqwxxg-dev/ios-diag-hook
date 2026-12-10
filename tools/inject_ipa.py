#!/usr/bin/env python3
"""
inject_ipa.py - inject a dylib into an .ipa on any OS (no macOS required).

The dylib is taken either from a .deb package (ar + data.tar.*) or from a
plain file, copied into Payload/<App>.app/Frameworks/ and registered with an
LC_LOAD_DYLIB load command in the app's main executable. Everything else in
the archive is copied through byte for byte, including entry modes, so the
result is a normal IPA that a sideloading tool can sign.

The bundle's original code signature is removed (every _CodeSignature and
SC_Info). The injection changes the main executable and adds a framework, so
the old seal is guaranteed to be invalid, and installers such as
Sideloadly refuse the app with "A signed resource has been added, modified, or
deleted" (0xE8008017) instead of re-sealing it. Signing belongs to the
sideloading tool; a clean bundle is what it expects.

Examples
--------
    python tools/inject_ipa.py --ipa Razval.ipa \
        --deb com.sqwxxg.telemetry_1.0.0_iphoneos-arm64.deb -o Razval-telemetry.ipa

    python tools/inject_ipa.py --ipa Razval.ipa \
        --dylib libTelemetry.dylib -o Razval-telemetry.ipa

    python tools/inject_ipa.py --ipa Razval.ipa \
        --dylib libTelemetry.dylib --dylib libutil.dylib -o Razval-telemetry.ipa

Repeat --dylib to inject several dylibs in one pass; each one gets its own
LC_LOAD_DYLIB. A file can be renamed inside the bundle with `path=Name`.

The injected dylib hides itself from the in-process scanners at runtime (see
cpp/util/shield.mm), so this script only has to produce a valid, signable IPA.
It needs nothing beyond the Python standard library.

Nothing inside the bundle is edited byte-wise. The anti-cheat client hashes
Data/Managed/Metadata/global-metadata.dat at startup and reports the digest
with the length of the file; rewriting even a single byte of it makes that
report mismatch. Only the main executable's load commands and the added
Frameworks/ entry differ from the shipped archive.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import lzma
import os
import plistlib
import shutil
import struct
import sys
import tarfile
import tempfile
import time
import zipfile
import zlib

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE  # same value, byte-swapped on disk
FAT_MAGIC = 0xCAFEBABE
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F

DYLIB_NAME = "libTelemetry.dylib"
INSTALL_PATH = "@executable_path/Frameworks/" + DYLIB_NAME


class InjectionError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# .deb handling
# ---------------------------------------------------------------------------

def _ar_members(blob: bytes):
    if not blob.startswith(b"!<arch>\n"):
        raise InjectionError("not an ar archive")
    offset = 8
    while offset + 60 <= len(blob):
        header = blob[offset:offset + 60]
        name = header[0:16].decode("utf-8", "replace").strip().rstrip("/")
        try:
            size = int(header[48:58].decode("ascii").strip() or 0)
        except ValueError:
            break
        body = blob[offset + 60:offset + 60 + size]
        yield name, body
        offset += 60 + size + (size & 1)


def _decompress_tar(name: str, body: bytes) -> bytes:
    if name.endswith(".xz") or name.endswith(".lzma"):
        return lzma.decompress(body)
    if name.endswith(".gz"):
        return gzip.decompress(body)
    if name.endswith(".bz2"):
        import bz2
        return bz2.decompress(body)
    if name.endswith(".zst"):
        raise InjectionError("zstd-compressed data.tar is not supported")
    return body


def dylibs_from_deb(path: str):
    """Returns {basename: bytes} for every dylib in the package."""
    with open(path, "rb") as handle:
        blob = handle.read()

    found = {}
    for name, body in _ar_members(blob):
        if not name.startswith("data.tar"):
            continue
        raw = _decompress_tar(name, body)
        with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
            for member in tar.getmembers():
                if member.isfile() and member.name.endswith(".dylib"):
                    extracted = tar.extractfile(member)
                    if extracted is not None:
                        found[os.path.basename(member.name)] = extracted.read()
    return found


def pick_dylib(blob_by_name, preferred: str) -> tuple[str, bytes]:
    if preferred in blob_by_name:
        return preferred, blob_by_name[preferred]
    if len(blob_by_name) == 1:
        name = next(iter(blob_by_name))
        return name, blob_by_name[name]
    if not blob_by_name:
        raise InjectionError(
            "no .dylib inside the deb - build the Telemetry tweak first")
    raise InjectionError(
        "deb contains several dylibs (%s); pass --dylib-name"
        % ", ".join(sorted(blob_by_name)))


# ---------------------------------------------------------------------------
# Mach-O load command injection
# ---------------------------------------------------------------------------

def _thin_add_load_dylib(buf: bytearray, base: int, size: int, install_path: str) -> bool:
    magic = struct.unpack_from("<I", buf, base)[0]
    if magic != MH_MAGIC_64:
        raise InjectionError("slice at 0x%x is not a 64-bit little-endian Mach-O" % base)

    ncmds, sizeofcmds = struct.unpack_from("<II", buf, base + 16)
    end_of_commands = base + 32 + sizeofcmds
    limit = base + size

    first_section = None
    text_filesize = None
    existing = set()

    offset = base + 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", buf, offset)
        if cmdsize < 8:
            raise InjectionError("corrupt load command at 0x%x" % offset)

        if cmd == LC_SEGMENT_64:
            segname = bytes(buf[offset + 8:offset + 24]).rstrip(b"\0").decode("ascii", "replace")
            filesize = struct.unpack_from("<Q", buf, offset + 48)[0]
            nsects = struct.unpack_from("<I", buf, offset + 64)[0]
            if segname == "__TEXT":
                text_filesize = base + filesize
            section = offset + 72
            for _ in range(nsects):
                ssize = struct.unpack_from("<Q", buf, section + 40)[0]
                soff = struct.unpack_from("<I", buf, section + 48)[0]
                if ssize and soff:
                    first_section = soff if first_section is None else min(first_section, soff)
                section += 80
        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            name_offset = struct.unpack_from("<I", buf, offset + 8)[0]
            name = bytes(buf[offset + name_offset:offset + cmdsize]).split(b"\0")[0]
            existing.add(name.decode("utf-8", "replace"))

        offset += cmdsize

    if install_path in existing:
        print("  %s already present, skipping" % install_path)
        return False

    payload = install_path.encode("utf-8") + b"\0"
    cmdsize = (24 + len(payload) + 7) & ~7

    # The load commands have to stay inside the padding between the end of the
    # header and the first section's file data.
    room_end = limit
    if first_section is not None:
        room_end = min(room_end, base + first_section)
    if text_filesize is not None:
        room_end = min(room_end, text_filesize)

    if end_of_commands + cmdsize > room_end:
        raise InjectionError(
            "no room for a new load command (need %d bytes, %d available)"
            % (cmdsize, room_end - end_of_commands))

    command = bytearray(cmdsize)
    struct.pack_into("<IIIIII", command, 0,
                     LC_LOAD_DYLIB, cmdsize, 24, 2, 0x10000, 0x10000)
    command[24:24 + len(payload)] = payload

    buf[end_of_commands:end_of_commands + cmdsize] = command
    struct.pack_into("<II", buf, base + 16, ncmds + 1, sizeofcmds + cmdsize)

    print("  + LC_LOAD_DYLIB %s (%d bytes)" % (install_path, cmdsize))
    return True


def add_load_dylib(blob: bytes, install_paths) -> bytes:
    """Adds one LC_LOAD_DYLIB per install path, keeping the header in order."""
    buf = bytearray(blob)

    if len(buf) < 32:
        raise InjectionError("file is too small to be a Mach-O")

    magic = struct.unpack_from(">I", buf, 0)[0]
    if magic == FAT_MAGIC:
        count = struct.unpack_from(">I", buf, 4)[0]
        if count == 0 or count > 16:
            raise InjectionError("suspicious FAT slice count %d" % count)
        for index in range(count):
            cputype, _sub, offset, size, _align = struct.unpack_from(">IIIII", buf, 8 + index * 20)
            print("  FAT slice %d (cputype 0x%x) at 0x%x" % (index, cputype, offset))
            for install_path in install_paths:
                _thin_add_load_dylib(buf, offset, size, install_path)
        return bytes(buf)

    for install_path in install_paths:
        _thin_add_load_dylib(buf, 0, len(buf), install_path)
    return bytes(buf)


def describe_dylibs(blob: bytes):
    """Returns the LC_LOAD_DYLIB paths of a thin 64-bit Mach-O."""
    magic = struct.unpack_from("<I", blob, 0)[0]
    if magic != MH_MAGIC_64:
        return []
    ncmds = struct.unpack_from("<I", blob, 16)[0]
    offset = 32
    names = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", blob, offset)
        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            name_offset = struct.unpack_from("<I", blob, offset + 8)[0]
            name = blob[offset + name_offset:offset + cmdsize].split(b"\0")[0]
            names.append(name.decode("utf-8", "replace"))
        offset += cmdsize
    return names


# ---------------------------------------------------------------------------
# IPA handling
# ---------------------------------------------------------------------------

def is_bundle_signature( name: str ) -> bool:
    """True for the pieces of a bundle seal that the injection invalidates.

    CodeResources lists a digest of every file in the bundle. The injected
    dylib and the rewritten main executable both break it, and on-device
    verification (installd) rejects the app before the new signature is
    applied unless the stale seal is gone.
    """
    parts = name.split("/")
    return "_CodeSignature" in parts or "SC_Info" in parts


def find_app_dir(names) -> str:
    apps = sorted({
        "/".join(name.split("/")[:2])
        for name in names
        if name.startswith("Payload/") and name.count("/") >= 1
    })
    apps = [app for app in apps if app.endswith(".app")]
    if len(apps) != 1:
        raise InjectionError("expected exactly one Payload/*.app, found %r" % apps)
    return apps[0]


def bundle_executable(archive: zipfile.ZipFile, app_dir: str) -> str:
    info_path = app_dir + "/Info.plist"
    try:
        info = plistlib.loads(archive.read(info_path))
    except KeyError:
        raise InjectionError("%s is missing" % info_path)
    executable = info.get("CFBundleExecutable")
    if not executable:
        raise InjectionError("CFBundleExecutable is missing from Info.plist")
    return executable


def _entry_data_offset(handle, info: zipfile.ZipInfo) -> int:
    """Returns the file offset where an entry's compressed data starts."""
    handle.seek(info.header_offset)
    header = handle.read(30)
    if len(header) < 30 or header[:4] != b"PK\x03\x04":
        raise InjectionError("bad local header for %s" % info.filename)
    name_length, extra_length = struct.unpack_from("<HH", header, 26)
    return info.header_offset + 30 + name_length + extra_length


def iter_entry_data(handle, info: zipfile.ZipInfo, chunk_size: int = 1024 * 1024):
    """Yields an entry's uncompressed bytes, read straight from its data offset.

    zipfile.open() on Python 3.14 returns wrong bytes for this archive's
    largest entry (Data/data.unity3d): the streamed copy produced a CRC that
    matched neither the directory nor the file 7-Zip reads as intact. Seeking
    to the recorded compressed range and inflating it here avoids that path
    entirely, and the caller recomputes the CRC over what it actually copied.
    """
    handle.seek(_entry_data_offset(handle, info))

    if info.compress_type == zipfile.ZIP_STORED:
        remaining = info.compress_size
        while remaining > 0:
            data = handle.read(min(remaining, chunk_size))
            if not data:
                raise InjectionError("%s: archive is truncated" % info.filename)
            remaining -= len(data)
            yield data
        return

    if info.compress_type != zipfile.ZIP_DEFLATED:
        raise InjectionError("%s: unsupported compression method %d"
                             % (info.filename, info.compress_type))

    decompressor = zlib.decompressobj(-15)
    remaining = info.compress_size
    while remaining > 0:
        data = handle.read(min(remaining, chunk_size))
        if not data:
            raise InjectionError("%s: archive is truncated" % info.filename)
        remaining -= len(data)
        out = decompressor.decompress(data)
        if out:
            yield out
        if decompressor.eof:
            break

    out = decompressor.flush()
    if out:
        yield out


def verify_output(output_path: str, expected) -> None:
    """Re-reads every copied entry and checks its size and CRC.

    The copy pass does not trust zipfile's read path for this archive, so the
    finished file is checked against the bytes the copy actually wrote: a
    corrupted Data/data.unity3d makes the game lose most of its assets and the
    archive still looks fine from the outside.
    """
    if not expected:
        return

    print("verifying %d copied entries" % len(expected), flush=True)

    with zipfile.ZipFile(output_path) as archive, open(output_path, "rb") as handle:
        for name, (size, crc) in expected.items():
            info = archive.getinfo(name)
            if info.file_size != size or info.CRC != crc:
                raise InjectionError(
                    "%s: metadata differs (%d bytes, CRC %08X; expected %d, %08X)"
                    % (name, info.file_size, info.CRC, size, crc))

            total = 0
            running = 0
            for chunk in iter_entry_data(handle, info):
                running = zlib.crc32(chunk, running)
                total += len(chunk)

            if total != size or running != crc:
                raise InjectionError(
                    "%s: content is corrupt (%d bytes, CRC %08X; expected %d, %08X)"
                    % (name, total, running, size, crc))

    print("all copied entries verified", flush=True)


def inject(ipa_path: str, dylibs, output_path: str, verify: bool = True,
           file_sharing: bool = False):
    """dylibs is a sequence of (file_name, blob) pairs."""
    if not dylibs:
        raise InjectionError("nothing to inject")

    names = [name for name, _blob in dylibs]
    if len(set(names)) != len(names):
        raise InjectionError("duplicate dylib names: %r" % names)

    with zipfile.ZipFile(ipa_path) as source:
        app_dir = find_app_dir(source.namelist())
        executable = bundle_executable(source, app_dir)

        executable_path = "%s/%s" % (app_dir, executable)

        # Derived from the file name so that a diagnostic build loads its own
        # copy instead of pointing at the agent's path.
        install_paths = ["@executable_path/Frameworks/" + name for name in names]
        dylib_paths = {
            "%s/Frameworks/%s" % (app_dir, name): (name, blob)
            for name, blob in dylibs
        }

        try:
            original = source.read(executable_path)
        except KeyError:
            raise InjectionError("%s is missing" % executable_path)

        print("app:        %s" % app_dir)
        print("executable: %s (%d bytes)" % (executable_path, len(original)))
        for name, blob in dylibs:
            print("dylib:      %s/Frameworks/%s (%d bytes)"
                  % (app_dir, name, len(blob)))

        patched = add_load_dylib(original, install_paths)
        present = describe_dylibs(patched)
        for install_path in install_paths:
            if install_path not in present:
                raise InjectionError("load command verification failed for %s"
                                     % install_path)

        # The diagnostic dylib writes its report into the app's Documents
        # directory. Without these two keys that directory is invisible: Files
        # shows nothing and the log can only be pulled from a backup.
        plist_path = app_dir + "/Info.plist"
        patched_plist = None
        if file_sharing:
            try:
                info_plist = plistlib.loads(source.read(plist_path))
            except KeyError:
                raise InjectionError("%s is missing" % plist_path)
            info_plist["UIFileSharingEnabled"] = True
            info_plist["LSSupportsOpeningDocumentsInPlace"] = True
            patched_plist = plistlib.dumps(info_plist, fmt=plistlib.FMT_XML)
            print("plist:      %s (documents now visible in Files)" % plist_path)

        total = len(source.infolist())
        done = 0
        stripped = 0
        copied = {}

        with open(ipa_path, "rb") as source_handle, \
                zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED,
                                 allowZip64=True) as target:
            for entry in source.infolist():
                done += 1
                if done % 25 == 0 or done == total:
                    print("  packing %d/%d" % (done, total), flush=True)

                if is_bundle_signature(entry.filename):
                    stripped += 1
                    continue

                if entry.filename in dylib_paths:
                    continue  # replaced below

                if entry.is_dir():
                    target.writestr(entry, b"")
                    continue

                info = zipfile.ZipInfo(entry.filename, entry.date_time)
                info.compress_type = entry.compress_type
                info.external_attr = entry.external_attr
                info.create_system = entry.create_system
                info.comment = entry.comment

                # Zip64 only when the entry genuinely cannot be described by a
                # classic local header. Forcing it everywhere rewrites every
                # header in the archive into a form the shipped IPA never used:
                # version 45, 0xFFFFFFFF sizes and a zip64 extra field. The
                # bundle is installed by libarchive, and keeping the output
                # structurally identical to the input is worth more than the
                # uniformity is.
                needs_zip64 = (entry.file_size >= 0xFFFFFFFF or
                               entry.compress_size >= 0xFFFFFFFF)

                if entry.filename == executable_path:
                    with target.open(info, "w", force_zip64=needs_zip64) as handle:
                        handle.write(patched)
                    continue

                if patched_plist is not None and entry.filename == plist_path:
                    with target.open(info, "w", force_zip64=needs_zip64) as handle:
                        handle.write(patched_plist)
                    copied[entry.filename] = (len(patched_plist),
                                              zlib.crc32(patched_plist) & 0xFFFFFFFF)
                    continue

                written = 0
                running = 0

                with target.open(info, "w", force_zip64=needs_zip64) as dst:
                    # Read through the compressed range directly: Python 3.14's
                    # zipfile.open() yields wrong bytes for this archive's
                    # largest entry, and the destination CRC is recomputed from
                    # what is written, so nothing depends on its read path.
                    for chunk in iter_entry_data(source_handle, entry):
                        running = zlib.crc32(chunk, running)
                        written += len(chunk)
                        dst.write(chunk)

                # The expectation is what was actually copied, not what the
                # source directory claims. Some repacked IPAs carry a stale CRC
                # for data.unity3d even though the payload is byte-identical to
                # the original (same SHA-256 across three separate copies), and
                # trusting the directory would reject a perfectly good archive.
                # A genuine discrepancy is reported instead of hidden.
                running &= 0xFFFFFFFF
                if written != entry.file_size or running != entry.CRC:
                    print("  ! %s: source directory says %d bytes / %08X, "
                          "payload is %d bytes / %08X (keeping the payload)"
                          % (entry.filename, entry.file_size, entry.CRC,
                             written, running))

                copied[entry.filename] = (written, running)

            for dylib_path, (_name, blob) in dylib_paths.items():
                dylib_info = zipfile.ZipInfo(dylib_path, time.localtime()[:6])
                dylib_info.compress_type = zipfile.ZIP_DEFLATED
                dylib_info.external_attr = 0o100755 << 16
                dylib_info.create_system = 3
                with target.open(dylib_info, "w") as handle:
                    handle.write(blob)

        print("stripped %d stale signature entr%s"
              % (stripped, "y" if stripped == 1 else "ies"))

        try:
            if verify:
                verify_output(output_path, copied)
        except Exception:
            # A broken archive is worse than no archive: it installs and then
            # the game misses its assets.
            if os.path.exists(output_path):
                os.remove(output_path)
            raise

        print("wrote %s" % output_path)


def parse_dylib_argument(value: str):
    """Accepts 'path' or 'path=Name' and returns (name, blob).

    The injected name is used verbatim as the file name inside Frameworks/,
    so it may be any basename, with or without a .dylib suffix.
    """
    path = value
    name = None
    if "=" in value:
        candidate_path, candidate_name = value.rsplit("=", 1)
        if candidate_name and "/" not in candidate_name and "\\" not in candidate_name:
            path, name = candidate_path, candidate_name
    if not os.path.isfile(path):
        raise InjectionError("%s not found" % path)
    with open(path, "rb") as handle:
        blob = handle.read()
    if not blob:
        raise InjectionError("%s is empty" % path)
    return (name or os.path.basename(path)), blob


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Inject dylibs into an .ipa")
    parser.add_argument("--ipa", required=True, help="source .ipa")
    parser.add_argument("-o", "--output", help="output .ipa (default: <ipa>-telemetry.ipa)")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--deb", help=".deb that contains the dylib")
    source.add_argument("--dylib", action="append", metavar="PATH[=NAME]",
                        help=".dylib file to inject; repeat for several dylibs")
    parser.add_argument("--dylib-name", default=DYLIB_NAME,
                        help="name to give the dylib taken from --deb")
    parser.add_argument("--force", action="store_true", help="overwrite the output")
    parser.add_argument("--file-sharing", action="store_true",
                        help="make the app's Documents directory visible in Files")
    parser.add_argument("--no-verify", action="store_true",
                        help="skip reading the finished archive back (faster, unsafe)")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.ipa):
        print("error: %s not found" % args.ipa, file=sys.stderr)
        return 2

    output = args.output or os.path.splitext(args.ipa)[0] + "-telemetry.ipa"
    if os.path.exists(output) and not args.force:
        print("error: %s exists (use --force)" % output, file=sys.stderr)
        return 2

    try:
        if args.deb:
            dylibs = dylibs_from_deb(args.deb)
            print("deb dylibs: %s" % (", ".join(sorted(dylibs)) or "none"))
            dylibs = [pick_dylib(dylibs, args.dylib_name)]
        else:
            dylibs = [parse_dylib_argument(value) for value in args.dylib]

        inject(args.ipa, dylibs, output, verify=not args.no_verify,
               file_sharing=args.file_sharing)
    except InjectionError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())

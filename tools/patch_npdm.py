#!/usr/bin/env python3
"""MH Rise's own main.npdm, with what rise-link (an exlaunch module) needs from the system added:

- the SD card (filesystem permissions, for its log);
- the kernel calls exlaunch hooks the game with, which a game doesn't normally have. Without them Rise closed at start
  with 2168-0008 "Undefined System Call", svc 0x74 (svcMapProcessMemory) (2026-12-03 crash reports): exlaunch maps the
  game's code a second time, writable, to put its hooks in.

Both go in ACI0 (what the process gets) and ACID (what it may have; Atmosphère checks the first is within the second).
Everything else (stack, memory, services, threads) stays the game's. Atmosphère loads the result from
atmosphere/contents/0100B04011742000/exefs/main.npdm; delete that file to undo.

    python3 patch_npdm.py <your dump's exefs/main.npdm> [out]      (out: main.npdm next to this script)
"""
import os
import struct
import sys

RISE = 0x0100B04011742000
ALL = 0xFFFFFFFFFFFFFFFF

# exlaunch's kernel calls: svcSetProcessMemoryPermission 0x73, svcMapProcessMemory 0x74, svcUnmapProcessMemory 0x75,
# svcQueryProcessMemory 0x76, svcMapProcessCodeMemory 0x77, svcUnmapProcessCodeMemory 0x78, and for getting its own
# process handle without Mesosphère: svcCreateSession 0x40, svcReplyAndReceive 0x43
SVCS = [0x40, 0x43, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78]
PAD = 0xFFFFFFFF  # an unused kernel capability entry


def is_svc_cap(c):
    # Syscall mask capability: low bits 0b01111 (four ones then a zero)
    return c != PAD and (c & 0x1F) == 0x0F


def add_svcs(caps):
    """caps: list of u32. Returns (new list, svcs that were missing)"""
    caps = list(caps)
    missing = []
    for svc in SVCS:
        index, bit = svc // 24, svc % 24
        for i, c in enumerate(caps):
            if is_svc_cap(c) and (c >> 29) == index:
                if not c & (1 << (bit + 5)):
                    caps[i] = c | (1 << (bit + 5))
                    missing.append(svc)
                break
        else:
            new = (index << 29) | (1 << (bit + 5)) | 0x0F
            if PAD in caps:
                caps[caps.index(PAD)] = new
            else:
                caps.append(new)
            missing.append(svc)
    return caps, missing


def patch_section(sec, kac_off_at, kac_size_at, other_offs_at, size_fields):
    """sec: bytearray of one section (ACI0 or ACID). Rewrites its kernel capabilities with the svcs added, growing the
    section if needed (later parts move, their offsets and the size fields follow). Returns (section, missing svcs)."""
    kac_off, kac_size = struct.unpack_from("<II", sec, kac_off_at)
    caps = list(struct.unpack_from("<%dI" % (kac_size // 4), sec, kac_off))
    new_caps, missing = add_svcs(caps)
    grow = (len(new_caps) - len(caps)) * 4
    if grow:
        # keep the section's length a multiple of 16: pad the capabilities with unused entries
        while (len(sec) + grow) % 16:
            new_caps.append(PAD)
            grow += 4
    blob = struct.pack("<%dI" % len(new_caps), *new_caps)
    end = kac_off + kac_size
    out = bytearray(sec[:kac_off]) + blob + sec[end:]
    struct.pack_into("<I", out, kac_size_at, len(blob))
    if grow:
        for at in other_offs_at:  # parts after the capabilities move by grow
            off = struct.unpack_from("<I", out, at)[0]
            if off >= end:
                struct.pack_into("<I", out, at, off + grow)
        for at, base in size_fields:  # the section's own size fields (value = len - base)
            struct.pack_into("<I", out, at, len(out) - base)
    return out, missing


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    d = bytearray(open(sys.argv[1], "rb").read())
    if d[:4] != b"META":
        print("not an npdm (no META): give the main.npdm from the game's exefs")
        return 1
    aci0_off, aci0_size, acid_off, acid_size = struct.unpack_from("<IIII", d, 0x70)
    aci0 = bytearray(d[aci0_off:aci0_off + aci0_size])
    acid = bytearray(d[acid_off:acid_off + acid_size])
    if aci0[:4] != b"ACI0" or acid[0x200:0x204] != b"ACID":
        print("ACI0/ACID not where the header says: not a normal npdm")
        return 1
    pid = struct.unpack_from("<Q", aci0, 0x10)[0]
    if pid != RISE:
        print("this npdm is for %016X, not MH Rise (%016X): stopped" % (pid, RISE))
        return 1

    # Filesystem: ACI0 FsAccessControl and ACID FsAccessHeader both have the u64 permissions at +4
    fac = struct.unpack_from("<I", aci0, 0x20)[0]
    fah = struct.unpack_from("<I", acid, 0x220)[0]
    fs_before = (struct.unpack_from("<Q", aci0, fac + 4)[0], struct.unpack_from("<Q", acid, fah + 4)[0])
    struct.pack_into("<Q", aci0, fac + 4, ALL)
    struct.pack_into("<Q", acid, fah + 4, ALL)

    # Kernel calls. ACI0: FAC 0x20, SAC 0x28, KAC 0x30 (offset, size each). ACID: FAC 0x220, SAC 0x228, KAC 0x230;
    # its size field at 0x204 counts from after the 0x100-byte signature.
    aci0, miss0 = patch_section(aci0, 0x30, 0x34, [0x20, 0x28], [])
    acid, miss1 = patch_section(acid, 0x230, 0x234, [0x220, 0x228], [(0x204, 0x100)])

    # Lay the sections out again in their original order, header offsets and sizes updated
    parts = sorted([(aci0_off, "aci0"), (acid_off, "acid")])
    out = bytearray(d[:parts[0][0]])
    new = {"aci0": aci0, "acid": acid}
    where = {}
    for _, name in parts:
        while len(out) % 16:
            out.append(0)
        where[name] = len(out)
        out += new[name]
    struct.pack_into("<IIII", out, 0x70, where["aci0"], len(aci0), where["acid"], len(acid))

    dst = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.npdm")
    open(dst, "wb").write(out)
    print("filesystem permissions %016X / %016X -> all" % fs_before)
    print("kernel calls added: ACI0 %s, ACID %s" % (" ".join("%02x" % s for s in miss0) or "none (had them)",
                                                    " ".join("%02x" % s for s in miss1) or "none (had them)"))
    print("written to %s" % dst)
    print("copy it to atmosphere/contents/0100B04011742000/exefs/main.npdm on the SD card")
    return 0


if __name__ == "__main__":
    sys.exit(main())

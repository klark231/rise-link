#!/usr/bin/env python3
"""Lets MH Rise open the SD card, so rise-link can write its log there: a copy of the game's own main.npdm with only
the filesystem permissions widened (in ACI0 and ACID). Everything else (stack, memory, services, threads) stays the
game's. Atmosphère loads it from atmosphere/contents/0100B04011742000/exefs/main.npdm; delete that file to undo.

    python3 patch_npdm.py <your dump's exefs/main.npdm> [out]      (out: main.npdm next to this script)
"""
import struct, sys, os

RISE = 0x0100B04011742000
ALL = 0xFFFFFFFFFFFFFFFF


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 1
    d = bytearray(open(sys.argv[1], "rb").read())
    if d[:4] != b"META":
        print("not an npdm (no META): give the main.npdm from the game's exefs")
        return 1
    aci0, _, acid, _ = struct.unpack_from("<IIII", d, 0x70)
    if d[aci0:aci0 + 4] != b"ACI0" or d[acid + 0x200:acid + 0x204] != b"ACID":
        print("ACI0/ACID not where the header says: not a normal npdm")
        return 1
    pid = struct.unpack_from("<Q", d, aci0 + 0x10)[0]
    if pid != RISE:
        print("this npdm is for %016X, not MH Rise (%016X): stopped" % (pid, RISE))
        return 1
    fac = aci0 + struct.unpack_from("<I", d, aci0 + 0x20)[0]   # ACI0 FsAccessControl: u8 version, pad, u64 permissions
    fah = acid + struct.unpack_from("<I", d, acid + 0x220)[0]  # ACID FsAccessHeader: the same layout
    before = (struct.unpack_from("<Q", d, fac + 4)[0], struct.unpack_from("<Q", d, fah + 4)[0])
    struct.pack_into("<Q", d, fac + 4, ALL)
    struct.pack_into("<Q", d, fah + 4, ALL)
    out = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.npdm")
    open(out, "wb").write(d)
    print("filesystem permissions %016X / %016X -> all; written to %s" % (before[0], before[1], out))
    print("copy it to atmosphere/contents/0100B04011742000/exefs/main.npdm on the SD card")
    return 0


if __name__ == "__main__":
    sys.exit(main())

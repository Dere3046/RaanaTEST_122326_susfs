#!/usr/bin/env python3
import sys

MAGIC_XOR = 0x6F3A91C4D8257E1B
TARGETS = [
    '/proc/susfs_path',
    '/proc/susfs_kstat',
    '/proc/susfs_open_redirect',
    '/proc/susfs_map',
    '/proc/susfs_hide_mounts',
    '/proc/susfs_hide_modules',
    '/proc/susfs_enable_log',
    '/proc/susfs_avc_spoof',
    '/proc/susfs_opath',
    '/proc/susfs_priority_uid',
    '/proc/stub_debug',
    '/sys/module/susfs_guard_lkm',
]
STATE_NAMES = {
    0: "CLEAN (no hit)",
    1: "DIRECT_STAT (visible via stat)",
    2: "EEXIST_BYPASS (stat=ENOENT and mkdir=EEXIST)",
    3: "DIFF_MISMATCH (stat=ENOENT and mkdir!=baseline, e.g. EACCES)",
}

def decode(hex_str: str):
    s = hex_str.strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    magic = int(s, 16)
    raw = magic ^ MAGIC_XOR
    lo48 = raw & ((1 << 48) - 1)
    tag = (raw >> 48) & 0xFFFF
    expected = ((lo48 ^ (lo48 >> 16) ^ (lo48 >> 32)) * 0x9E37 + 0x517C) & 0xFFFF

    states = lo48 & 0xFFFFFF
    c_direct = (lo48 >> 24) & 0xF
    c_eexist = (lo48 >> 28) & 0xF
    c_diff = (lo48 >> 32) & 0xF
    total = (lo48 >> 36) & 0xF
    meta = (lo48 >> 40) & 0xFF

    print(f"Magic   : {magic:016X}")
    print(f"Checksum: {'OK' if tag == expected else f'MISMATCH (got {tag:04X}, exp {expected:04X})'}")
    print(f"Baseline: meta=0x{meta:02X} (/proc_absent==ENOENT: {bool(meta & 1)}, /sys_absent==EACCES: {bool(meta & 2)})")
    print(f"Summary : total={total}/12 | direct={c_direct} | eexist={c_eexist} | diff={c_diff}")
    print("Hits:")
    any_hit = False
    for i, name in enumerate(TARGETS):
        st = (states >> (2 * i)) & 0x3
        if st != 0:
            any_hit = True
            print(f"  [{i:02d}] {name:<30} -> {STATE_NAMES[st]}")
    if not any_hit:
        print("  (none)")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: decode_magic.py <16-hex-magic>")
        sys.exit(1)
    decode(sys.argv[1])

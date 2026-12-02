"""Fixed header and zero padding fixtures. None is used as an executable."""

from struct import pack_into


LIMIT = 16 * 1024 * 1024
COFF = 68
OPTIONAL = 88
TABLE32 = 184


def tiny_image(*, plus=False, names=(b"eight888",), raw=False, largest=False):
    optional_size = 112 if plus else 96
    table = OPTIONAL + optional_size
    headers = table + len(names) * 40
    first_raw = headers if raw else 0
    data = bytearray(headers + (16 if raw else 0))
    data[:2] = b"MZ"
    pack_into("<I", data, 60, 64)
    data[64:68] = b"PE\0\0"
    pack_into("<HHI", data, COFF, 0x8664 if plus else 0x14C, len(names), 0x89ABCDEF)
    pack_into("<HH", data, COFF + 16, optional_size, 0x0022)
    pack_into("<H", data, OPTIONAL, 0x20B if plus else 0x10B)
    if plus:
        pack_into("<Q", data, OPTIONAL + 24, 0xFEDCBA9876543210)
    else:
        pack_into("<I", data, OPTIONAL + 28, 0x00400000)
    pack_into("<II", data, OPTIONAL + 32, 4096, 512)
    pack_into("<II", data, OPTIONAL + 56, 8192, headers)
    pack_into("<H", data, OPTIONAL + 68, 3)
    for i, name in enumerate(names):
        row = table + i * 40
        data[row:row + 8] = name.ljust(8, b"\0")
        pack_into("<IIII", data, row + 8, 16 if not largest else 0xFFFFFFFF,
                  4096 + i * 4096 if not largest else 0xFFFFFFFF,
                  16 if raw and i == 0 else 0, first_raw if i == 0 else 0)
        pack_into("<I", data, row + 36, 0x40000040 if not largest else 0xFFFFFFFF)
    return data


def changed(data, field, offset, value):
    result = bytearray(data)
    pack_into(field, result, offset, value)
    return result


def cases():
    pe32 = tiny_image()
    pe64 = tiny_image(plus=True, names=(b"A\xff\x01\\Z\0\x80\xfe",), raw=True)
    section = tiny_image(raw=True)
    return {
        "synthetic32.bin": (pe32, None),
        "synthetic64.bin": (pe64, None),
        "max-sections.bin": (tiny_image(names=(b"\xff" * 8,) * 96, largest=True), None),
        "empty.bin": (b"", "PE_TRUNCATED_DOS"),
        "dos-63.bin": (pe32[:63], "PE_TRUNCATED_DOS"),
        "mz-bad.bin": (b"XX" + pe32[2:], "PE_DOS_SIGNATURE"),
        "offset-in-dos.bin": (changed(pe32, "<I", 60, 63), "PE_INVALID_OFFSET"),
        "offset-unsigned.bin": (changed(pe32, "<I", 60, 0xFFFFFFFF), "PE_INVALID_OFFSET"),
        "offset-beyond.bin": (changed(pe32, "<I", 60, len(pe32) + 1), "PE_INVALID_OFFSET"),
        "signature-missing.bin": (pe32[:64], "PE_MISSING_SIGNATURE"),
        "signature-partial.bin": (pe32[:67], "PE_MISSING_SIGNATURE"),
        "signature-bad.bin": (changed(pe32, "<I", 64, 0x4500), "PE_SIGNATURE"),
        "coff-partial.bin": (pe32[:87], "PE_TRUNCATED_COFF"),
        "machine-arm64.bin": (changed(pe32, "<H", COFF, 0xAA64), "PE_UNSUPPORTED_MACHINE"),
        "magic-rom.bin": (changed(pe32, "<H", OPTIONAL, 0x107), "PE_UNSUPPORTED_FORMAT"),
        "optional-at-eof.bin": (pe32[:OPTIONAL + 95], "PE_TRUNCATED_OPTIONAL"),
        "optional-declared-at-max.bin": (changed(pe32, "<H", COFF + 16, 65535), "PE_TRUNCATED_OPTIONAL"),
        "optional-short.bin": (changed(pe32, "<H", COFF + 16, 69), "PE_OPTIONAL_HEADER"),
        "optional-magic-partial.bin": (changed(pe32, "<H", COFF + 16, 1), "PE_OPTIONAL_HEADER"),
        "mismatch-x86.bin": (changed(pe64, "<H", COFF, 0x14C), "PE_INCONSISTENT_HEADERS"),
        "mismatch-amd64.bin": (changed(pe32, "<H", COFF, 0x8664), "PE_INCONSISTENT_HEADERS"),
        "sections-zero.bin": (changed(pe32, "<H", COFF + 2, 0), "PE_SECTION_COUNT"),
        "sections-97.bin": (changed(pe32, "<H", COFF + 2, 97), "PE_SECTION_COUNT"),
        "section-last-byte.bin": (pe32[:-1], "PE_TRUNCATED_SECTIONS"),
        "section-table-outside.bin": (changed(pe32, "<H", COFF + 2, 2), "PE_TRUNCATED_SECTIONS"),
        "headers-before-end.bin": (changed(pe32, "<I", OPTIONAL + 60, 1), "PE_INCONSISTENT_HEADERS"),
        "headers-beyond-eof.bin": (changed(pe32, "<I", OPTIONAL + 60, len(pe32) + 1), "PE_INCONSISTENT_HEADERS"),
        "raw-offset-beyond.bin": (changed(section, "<I", TABLE32 + 20, len(section) + 1), "PE_RAW_RANGE"),
        "raw-last-byte.bin": (section[:-1], "PE_RAW_RANGE"),
        "raw-max-fields.bin": (
            changed(changed(section, "<I", TABLE32 + 20, 0xFFFFFFFF),
                    "<I", TABLE32 + 16, 0xFFFFFFFF), "PE_RAW_RANGE"),
    }


def materialize(root, selected):
    fixtures = cases()
    for name in selected:
        if name == "oversize.bin":
            with (root / name).open("xb") as handle:
                handle.truncate(LIMIT + 1)
        else:
            (root / name).write_bytes(fixtures[name][0])

"""Inspect a local PE executable without executing or copying its contents."""
import argparse
import hashlib
import json
from pathlib import Path
import struct


def inspect(path):
    path = Path(path)
    size = path.stat().st_size
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)

        def read_at(offset, count):
            if offset < 0 or count < 0 or offset + count > size:
                raise ValueError("Truncated PE file")
            stream.seek(offset)
            data = stream.read(count)
            if len(data) != count:
                raise ValueError("File changed during inspection")
            return data

        dos = read_at(0, 64)
        if dos[:2] != b"MZ":
            raise ValueError("Missing DOS signature")
        pe_offset = struct.unpack_from("<I", dos, 0x3c)[0]
        header = read_at(pe_offset, 24)
        if header[:4] != b"PE\0\0":
            raise ValueError("Missing PE signature")
        machine, count, timestamp, _, _, optional_size, flags = struct.unpack_from("<HHIIIHH", header, 4)
        if not 1 <= count <= 96:
            raise ValueError("Invalid PE section count")
        optional = read_at(pe_offset + 24, optional_size)
        if len(optional) < 32:
            raise ValueError("Truncated optional header")
        magic = struct.unpack_from("<H", optional)[0]
        if magic == 0x10b:
            kind = "PE32"
            image_base = struct.unpack_from("<I", optional, 28)[0]
        elif magic == 0x20b:
            kind = "PE32+"
            image_base = struct.unpack_from("<Q", optional, 24)[0]
        else:
            raise ValueError("Unsupported optional header")
        entry_rva = struct.unpack_from("<I", optional, 16)[0]
        sections = []
        for i in range(count):
            section = read_at(pe_offset + 24 + optional_size + 40 * i, 40)
            name = section[:8].split(b"\0", 1)[0].decode("ascii", errors="replace")
            virtual_size, rva, raw_size, raw_offset = struct.unpack_from("<IIII", section, 8)
            if raw_size and raw_offset + raw_size > size:
                raise ValueError("Section extends beyond file")
            section_hash = None
            if raw_size:
                stream.seek(raw_offset)
                remaining = raw_size
                h = hashlib.sha256()
                while remaining:
                    chunk = stream.read(min(remaining, 1024 * 1024))
                    if not chunk:
                        raise ValueError("File changed during inspection")
                    h.update(chunk)
                    remaining -= len(chunk)
                section_hash = h.hexdigest()
            sections.append({"name": name, "rva": hex(rva), "virtualSize": virtual_size,
                             "rawSize": raw_size, "rawOffset": raw_offset, "rawSha256": section_hash})
    return {"schemaVersion": 1, "filename": path.name, "size": size,
            "sha256": digest.hexdigest(), "machine": {0x14c: "x86", 0x8664: "x64",
            0xaa64: "arm64"}.get(machine, hex(machine)), "format": kind,
            "timestamp": timestamp, "characteristics": hex(flags),
            "imageBase": hex(image_base), "entryRva": hex(entry_rva), "sections": sections}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("--output", type=Path, help="Write a new JSON file; parent must exist")
    args = parser.parse_args()
    try:
        report = json.dumps(inspect(args.executable), indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as output:
                output.write(report)
        else:
            print(report, end="")
    except (OSError, ValueError, struct.error) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()

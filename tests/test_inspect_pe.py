import importlib.util
from pathlib import Path
import struct
import tempfile
import unittest
from tools.compare_targets import compare

spec = importlib.util.spec_from_file_location("inspect_pe", Path(__file__).resolve().parents[1] / "tools/inspect_pe.py")
inspect_pe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inspect_pe)


def fixture(is_64=False):
    data = bytearray(512)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3c, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    optional_size = 240 if is_64 else 224
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if is_64 else 0x14c,
                     1, 0, 0, 0, optional_size, 2)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20b if is_64 else 0x10b)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    if is_64:
        struct.pack_into("<Q", data, optional + 24, 0x140000000)
    else:
        struct.pack_into("<I", data, optional + 28, 0x400000)
    section = optional + optional_size
    data[section:section + 5] = b".text"
    struct.pack_into("<IIII", data, section + 8, 16, 0x1000, 0, 0)
    return data


class InspectTests(unittest.TestCase):
    def test_pe32_and_pe64(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            for wide in (False, True):
                path.write_bytes(fixture(wide))
                result = inspect_pe.inspect(path)
                self.assertEqual(result["machine"], "x64" if wide else "x86")
                self.assertEqual(result["imageBase"], "0x140000000" if wide else "0x400000")
                self.assertEqual(result["sections"][0]["name"], ".text")
                self.assertEqual(len(result["sha256"]), 64)

    def test_rejects_invalid_and_truncated_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            for data in (b"bad", bytes(512), fixture()[:200]):
                path.write_bytes(data)
                with self.assertRaises(ValueError):
                    inspect_pe.inspect(path)

    def test_rejects_out_of_bounds_section(self):
        data = fixture()
        struct.pack_into("<II", data, 0x98 + 224 + 16, 1000, 400)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                inspect_pe.inspect(path)

    def test_compare_sections_and_executables(self):
        a = fixture()
        struct.pack_into("<II", a, 0x98 + 224 + 16, 32, 448)
        b = bytearray(a)
        b[450] = 42
        with tempfile.TemporaryDirectory() as tmp:
            first, second = Path(tmp) / "a.exe", Path(tmp) / "b.exe"
            first.write_bytes(a)
            second.write_bytes(b)
            result = compare([first, first, second])
            self.assertTrue(result["comparisons"][0]["sameExecutable"])
            self.assertTrue(result["comparisons"][0]["sectionsByIndex"][0]["sameRawBytes"])
            self.assertFalse(result["comparisons"][1]["sameExecutable"])
            self.assertFalse(result["comparisons"][1]["sectionsByIndex"][0]["sameRawBytes"])
            with self.assertRaises(ValueError):
                compare([first])


if __name__ == "__main__":
    unittest.main()

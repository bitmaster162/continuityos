"""Synthetic PE fixtures only: no native execution or platform trust claims."""
import struct
import unittest

from continuityos.h3.matched_pe_entry import PeContractError, inspect, make_companion, verify_pair


def put(raw, offset, value, fmt="<I"):
    struct.pack_into(fmt, raw, offset, value)


def fixture():
    raw = bytearray(0x600)
    raw[:2] = b"MZ"
    put(raw, 0x3C, 0x80)
    raw[0x80:0x84] = b"PE\0\0"
    put(raw, 0x84, 0x8664, "<H")
    put(raw, 0x86, 2, "<H")
    put(raw, 0x94, 240, "<H")
    put(raw, 0x96, 0x22, "<H")
    opt = 0x98
    put(raw, opt, 0x20B, "<H")
    put(raw, opt + 16, 0x1010)
    put(raw, opt + 56, 0x3000)
    put(raw, opt + 60, 0x200)
    put(raw, opt + 68, 3, "<H")
    put(raw, opt + 108, 16)
    for i, (rva, pointer, flags) in enumerate(((0x1000, 0x200, 0x60000020), (0x2000, 0x400, 0x40000040))):
        s = opt + 240 + i * 40
        for off, value in ((8, 0x180), (12, rva), (16, 0x200), (20, pointer), (36, flags)):
            put(raw, s + off, value)
    return bytes(raw)


def mutate(raw, offset, value, fmt="<I"):
    x = bytearray(raw)
    put(x, offset, value, fmt)
    return bytes(x)


class MatchedPeTests(unittest.TestCase):
    def test_pair(self):
        normal = fixture()
        custom, receipt = make_companion(normal, normal_rva=0x1010, custom_rva=0x1080)
        self.assertEqual(len(normal), len(custom))
        self.assertEqual(receipt["status"], "ENTRY_FIELD_ONLY")
        self.assertEqual(receipt["differing_bytes"], 1)
        self.assertFalse(receipt["production_can_execute"])
        self.assertEqual(receipt["symbol_provenance"], "NOT_EVALUATED")
        self.assertEqual(inspect(custom).entry_rva, 0x1080)
        self.assertEqual(receipt, verify_pair(normal, custom, normal_rva=0x1010, custom_rva=0x1080))

    def test_reject_non_entry_changes(self):
        normal = fixture()
        custom, _ = make_companion(normal, normal_rva=0x1010, custom_rva=0x1080)
        for offset in (0x40, 0x220, 0x500, len(custom) - 1):
            with self.subTest(offset=offset), self.assertRaises(PeContractError):
                altered = bytearray(custom)
                altered[offset] ^= 1
                verify_pair(normal, bytes(altered), normal_rva=0x1010, custom_rva=0x1080)

    def test_reject_invalid_rva(self):
        for rva in (True, -1, 0, 0x1010, 0x1180, 0x2000, 0x3000, 0x100000000, "4224"):
            with self.subTest(rva=rva), self.assertRaises(PeContractError):
                make_companion(fixture(), normal_rva=0x1010, custom_rva=rva)

    def test_reject_malformed_images(self):
        raw = fixture()
        opt, table = 0x98, 0x98 + 240
        mutations = [
            (0x3C, 0xFFFFFFFF, "<I"), (0x84, 0x14C, "<H"),
            (0x86, 0, "<H"), (0x86, 97, "<H"), (0x94, 224, "<H"),
            (0x96, 0x2022, "<H"), (opt, 0x10B, "<H"),
            (opt + 64, 1, "<I"), (opt + 68, 2, "<H"),
            (opt + 108, 15, "<I"), (opt + 144, 1, "<I"),
            (opt + 148, 1, "<I"), (opt + 60, 1, "<I"),
            (table + 36, 0xE0000020, "<I"), (table + 36, 0x40000020, "<I"),
            (table + 20, 0, "<I"), (table + 20, 0x500, "<I"),
            (table + 40 + 20, 0x200, "<I"), (table + 40 + 12, 0x1000, "<I"),
        ]
        for offset, value, fmt in mutations:
            with self.subTest(offset=offset, value=value), self.assertRaises(PeContractError):
                inspect(mutate(raw, offset, value, fmt))
        for item in (raw[:63], raw[:0x200], bytearray(raw), b"not PE"):
            with self.subTest(item_type=type(item)), self.assertRaises(PeContractError):
                inspect(item)

    def test_expected_entry_binding(self):
        with self.assertRaises(PeContractError):
            make_companion(fixture(), normal_rva=0x1020, custom_rva=0x1080)
        normal = fixture()
        custom, _ = make_companion(normal, normal_rva=0x1010, custom_rva=0x1080)
        with self.assertRaises(PeContractError):
            verify_pair(normal, custom, normal_rva=0x1010, custom_rva=0x1090)
        with self.assertRaises(PeContractError):
            verify_pair(normal, custom + b"\0", normal_rva=0x1010, custom_rva=0x1080)

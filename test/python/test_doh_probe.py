"""Unit tests for scripts/doh_probe.py — no network."""
import struct
import unittest

import doh_probe


def answer_for(query, rcode=0, ips=(), qid=None, flags=None):
    """Build a DNS response echoing `query`'s question with A answers."""
    qid = int.from_bytes(query[:2], "big") if qid is None else qid
    flags = (0x8180 | rcode) if flags is None else flags
    body = struct.pack(">HHHHHH", qid, flags, 1, len(ips), 0, 0) + query[12:]
    for ip in ips:
        body += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes(int(p) for p in ip.split("."))
    return body


class BuildQueryTest(unittest.TestCase):
    def test_encodes_labels_and_type(self):
        q = doh_probe.build_query("ads.example.com.")
        self.assertEqual(q[12:], b"\x03ads\x07example\x03com\x00" + struct.pack(">HH", 1, 1))
        self.assertEqual(struct.unpack(">HHHHH", q[2:12]), (0x0100, 1, 0, 0, 0))


class ParseResponseTest(unittest.TestCase):
    def setUp(self):
        self.query = doh_probe.build_query("example.com")

    def test_reads_rcode_and_a_records(self):
        rcode, ips = doh_probe.parse_response(answer_for(self.query, ips=["93.184.216.34", "1.2.3.4"]), self.query)
        self.assertEqual((rcode, ips), (0, ["93.184.216.34", "1.2.3.4"]))

    def test_nxdomain(self):
        self.assertEqual(doh_probe.parse_response(answer_for(self.query, rcode=3), self.query), (3, []))

    def test_rejects_mismatched_id(self):
        other = (int.from_bytes(self.query[:2], "big") + 1) % 65536
        with self.assertRaises(ValueError):
            doh_probe.parse_response(answer_for(self.query, qid=other), self.query)

    def test_rejects_a_query_or_truncated_flag(self):
        with self.assertRaises(ValueError):
            doh_probe.parse_response(answer_for(self.query, flags=0x0100), self.query)
        with self.assertRaises(ValueError):
            doh_probe.parse_response(answer_for(self.query, flags=0x8380), self.query)

    def test_rejects_a_different_question(self):
        other = doh_probe.build_query("other.com")
        with self.assertRaises(ValueError):
            doh_probe.parse_response(answer_for(other, qid=int.from_bytes(self.query[:2], "big")), self.query)

    def test_rejects_short_and_truncated_messages(self):
        with self.assertRaises(ValueError):
            doh_probe.parse_response(b"\x00" * 5, self.query)
        full = answer_for(self.query, ips=["1.2.3.4"])
        with self.assertRaises(ValueError):
            doh_probe.parse_response(full[:-2], self.query)


if __name__ == "__main__":
    unittest.main()

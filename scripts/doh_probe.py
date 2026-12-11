#!/usr/bin/env python3
"""Build and validate wire-format DNS-over-HTTPS probes."""
import random
import struct
import urllib.error
import urllib.request


def build_query(domain, qtype=1):
    header = struct.pack(">HHHHHH", random.randint(0, 65535), 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(p)]) + p.encode("ascii") for p in domain.rstrip(".").split(".")
    ) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def skip_name(buf, off):
    while True:
        if off >= len(buf):
            raise ValueError("response bị cắt cụt")
        length = buf[off]
        if length == 0:
            return off + 1
        if length & 0xC0 == 0xC0:  # con trỏ nén tên
            return off + 2
        off += 1 + length


def parse_response(buf, query):
    if len(buf) < 12:
        raise ValueError("response quá ngắn")
    qid, flags, qdcount, ancount, _, _ = struct.unpack(">HHHHHH", buf[:12])
    if qid != int.from_bytes(query[:2], "big") or not flags & 0x8000 or flags & 0x0200 or qdcount != 1:
        raise ValueError("Invalid DNS response header")
    question_end = skip_name(buf, 12) + 4
    if buf[12:question_end].lower() != query[12:].lower():
        raise ValueError("Unexpected DNS question")
    rcode = flags & 0xF
    off = 12
    for _ in range(qdcount):
        off = skip_name(buf, off) + 4
    ips = []
    for _ in range(ancount):
        off = skip_name(buf, off)
        rtype, _, _, rdlen = struct.unpack(">HHIH", buf[off:off + 10])
        off += 10
        if off + rdlen > len(buf):
            raise ValueError("Truncated DNS answer")
        rdata = buf[off:off + rdlen]
        off += rdlen
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in rdata))
    return rcode, ips


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, token="", query=None):
    headers = {"User-Agent": "Serverless-Edge-DNS-Gateway-Healthcheck/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if query:
        headers.update({"Content-Type": "application/dns-message", "Accept": "application/dns-message"})
    req = urllib.request.Request(url, data=query, headers=headers)
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(req, timeout=10) as response:
        body = response.read(65536)
        if query and response.headers.get_content_type() != "application/dns-message":
            raise ValueError("Expected a DNS message")
        return body, response.headers


def probe(url, domain, token="", *, qtype=1):
    query = build_query(domain, qtype=qtype)
    body, headers = request(url, token, query)
    rcode, ips = parse_response(body, query)
    return rcode, ips, headers

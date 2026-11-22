"""Extract visible hostnames without retaining application payloads."""
import re

HOST = re.compile(rb"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)


def hostname(raw):
    """Validate hostname bytes and return lowercase ASCII text, or None when invalid.

    The input may contain a trailing DNS root dot. Only syntactically valid DNS name
    bytes are returned, so malformed packet data cannot become a dashboard hostname.
    """
    raw = raw.rstrip(b".")
    return raw.decode("ascii").lower() if HOST.fullmatch(raw) else None


def dns_query(data):
    """Extract the queried domain from one uncompressed DNS question payload.

    The input is a UDP DNS message. Responses, nonstandard question counts, truncated
    labels, and malformed names are ignored. Returns the hostname or None.
    """
    if len(data) < 17 or data[2] & 0xf8 or data[4:6] != b"\x00\x01":
        return
    labels = []
    offset = 12
    while offset < len(data):
        size = data[offset]
        offset += 1
        if size == 0:
            if offset + 4 <= len(data):
                return hostname(b".".join(labels))
            return
        if size > 63 or offset + size > len(data) or offset > 267:
            return
        labels.append(data[offset:offset + size])
        offset += size


def tls_name(data):
    """Read the visible Server Name Indication from a TLS ClientHello record.

    The input is one TCP payload beginning with a TLS handshake record. Only the
    hostname extension is extracted. Encrypted ClientHello and split TCP records may
    not expose a name to this single-packet parser.
    """
    if len(data) < 44 or data[:2] != b"\x16\x03" or data[5] != 1:
        return
    end = min(len(data), 5 + int.from_bytes(data[3:5], "big"),
              9 + int.from_bytes(data[6:9], "big"))
    pos = 44 + data[43]
    if pos + 2 > end:
        return
    pos += 2 + int.from_bytes(data[pos:pos + 2], "big")
    if pos >= end:
        return
    pos += 1 + data[pos]
    if pos + 2 > end:
        return
    end = min(end, pos + 2 + int.from_bytes(data[pos:pos + 2], "big"))
    pos += 2
    while pos + 4 <= end:
        kind = data[pos:pos + 2]
        size = int.from_bytes(data[pos + 2:pos + 4], "big")
        pos += 4
        if pos + size > end:
            return
        if kind == b"\x00\x00" and size >= 5 and data[pos + 2] == 0:
            length = int.from_bytes(data[pos + 3:pos + 5], "big")
            if length + 5 <= size:
                return hostname(data[pos + 5:pos + 5 + length])
        pos += size


def observed_site(packet, port, protocol):
    """Identify a domain when a captured DNS, HTTP, or TLS packet exposes one.

    The input is a raw IPv4 packet plus its remote port and transport protocol.
    Returns a source label and validated hostname, or two None values if unavailable.
    It does not decrypt HTTPS or read page paths, searches, or response content.
    """
    offset = (packet[0] & 15) * 4
    if protocol == "UDP" and port == 53:
        return "DNS query", dns_query(packet[offset + 8:])
    if protocol != "TCP" or len(packet) < offset + 20:
        return None, None
    length = (packet[offset + 12] >> 4) * 4
    if length < 20:
        return None, None
    payload = packet[offset + length:]
    if port == 443:
        return "TLS server name", tls_name(payload)
    if port == 80 and re.match(rb"[A-Z]+ [^\r\n]+ HTTP/1\.[01]\r\n", payload):
        headers = payload.partition(b"\r\n\r\n")[0]
        match = re.search(rb"\r\nHost:[ \t]*([^:\s]+)(?::[0-9]+)?[ \t]*(?:\r\n|$)", headers, re.I)
        if match:
            return "HTTP host", hostname(match[1])
    return None, None

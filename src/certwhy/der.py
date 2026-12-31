"""A small, strict reader for DER, the byte format of certificates."""
from datetime import datetime, timezone


class Bad(ValueError):
    """The bytes do not follow the format."""


class Node:
    __slots__ = ("tag", "raw", "value")

    def __init__(self, tag, raw, value):
        self.tag, self.raw, self.value = tag, raw, value

    def children(self):
        out, rest = [], self.value
        while rest:
            node, rest = read(rest)
            out.append(node)
        return out

    def expect(self, *tags):
        if self.tag not in tags:
            raise Bad(f"expected a field of type 0x{tags[0]:02x}, found 0x{self.tag:02x}")
        return self


def read(data):
    """Return the first field and the bytes after it."""
    if len(data) < 2:
        raise Bad("the data ends too early")
    tag, size, start = data[0], data[1], 2
    if tag & 0x1F == 0x1F:
        raise Bad("a field type that certificates do not use")
    if size == 0x80:
        raise Bad("a field without a fixed length")
    if size > 0x80:
        n = size & 0x7F
        if n > 4 or len(data) < 2 + n:
            raise Bad("a field length that cannot be read")
        size, start = int.from_bytes(data[2:2 + n], "big"), 2 + n
        if size < 0x80 or data[2] == 0:
            raise Bad("a field length written in a longer way than allowed")
    if len(data) < start + size:
        raise Bad("the data ends too early")
    return Node(tag, data[:start + size], data[start:start + size]), data[start + size:]


def one(data):
    node, rest = read(data)
    if rest:
        raise Bad("extra bytes after the end")
    return node


def oid(node):
    node.expect(0x06)
    if not node.value or node.value[-1] & 0x80:
        raise Bad("an identifier that ends too early")
    parts, n = [], 0
    for byte in node.value:
        n = n << 7 | byte & 0x7F
        if not byte & 0x80:
            parts.append(n)
            n = 0
    first = min(parts[0] // 40, 2)
    return ".".join(map(str, [first, parts[0] - 40 * first, *parts[1:]]))


def integer(node, tag=0x02):
    node.expect(tag)
    v = node.value
    if not v:
        raise Bad("an empty number")
    if len(v) > 1 and (v[0] == 0 and v[1] < 0x80 or v[0] == 0xFF and v[1] >= 0x80):
        raise Bad("a number with extra leading bytes")
    return int.from_bytes(v, "big", signed=True)


def boolean(node, tag=0x01):
    node.expect(tag)
    if node.value not in (b"\x00", b"\xff"):
        raise Bad("a yes/no value that is neither")
    return node.value == b"\xff"


def bits(node, tag=0x03):
    """Named bits as a set of positions."""
    node.expect(tag)
    if not node.value or node.value[0] > 7:
        raise Bad("a bit list that cannot be read")
    body = node.value[1:]
    return {i * 8 + j for i, byte in enumerate(body) for j in range(8) if byte >> (7 - j) & 1}


def bit_bytes(node):
    node.expect(0x03)
    if not node.value or node.value[0]:
        raise Bad("a bit list that is not whole bytes")
    return node.value[1:]


def time(node):
    """Return the time and any fault in how it is written."""
    node.expect(0x17, 0x18)
    text = node.value.decode("ascii", "replace")
    try:
        if node.tag == 0x17:
            year = int(text[:2])
            when = datetime.strptime(f"{1900 + year if year >= 50 else 2000 + year}{text[2:]}", "%Y%m%d%H%M%SZ")
            if len(text) != 13:
                raise ValueError
            return when.replace(tzinfo=timezone.utc), None
        if len(text) != 15:
            raise ValueError
        when = datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise Bad(f"a date that cannot be read: {text!r}") from None
    return when, "is before 2050 but uses the long date form" if when.year < 2050 else None

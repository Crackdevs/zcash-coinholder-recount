"""Protobuf fields and CometBFT 0.38 Merkle trees used by the saved responses."""

import base64
import hashlib
from collections import defaultdict


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).digest()


def b64(text):
    return base64.b64decode(text, validate=True)


def varint(number):
    # Negative gas values use the unsigned two's-complement bit pattern.
    number &= (1 << 64) - 1
    out = bytearray()
    while number >= 128:
        out.append(128 | (number & 127))
        number >>= 7
    out.append(number)
    return bytes(out)


def uint_field(tag, number):
    value = int(number)
    return varint(tag << 3) + varint(value) if value else b""


def bytes_field(tag, data):
    if not data:
        return b""
    return varint((tag << 3) | 2) + varint(len(data)) + data


def proto(raw):
    """Decode the two wire types used here, preserving repeated fields."""
    offset = 0
    fields = defaultdict(list)

    def read_varint():
        nonlocal offset
        value = 0
        for shift in range(0, 70, 7):
            require(offset < len(raw), "truncated varint")
            byte = raw[offset]
            offset += 1
            require(shift != 63 or byte < 2, "varint exceeds 64 bits")
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("invalid varint")

    while offset < len(raw):
        tag, kind = divmod(read_varint(), 8)
        require(tag > 0 and kind in (0, 2), "unsupported protobuf field")
        value = read_varint()
        if kind == 2:
            end = offset + value
            require(end <= len(raw), "truncated protobuf field")
            value = raw[offset:end]
            offset = end
        fields[tag].append(value)
    return fields


def one(fields, tag, default=None):
    values = fields.get(tag, [])
    if not values and default is not None:
        return default
    require(len(values) == 1, f"missing or repeated field {tag}")
    return values[0]


def encode_result(row):
    """Only code, data and the two gas values enter the execution commitment."""
    data = b64(row["data"]) if row["data"] else b""
    return (
        uint_field(1, row["code"])
        + bytes_field(2, data)
        + uint_field(5, row["gas_wanted"])
        + uint_field(6, row["gas_used"])
    )


def _split(size):
    # CometBFT puts the largest power of two strictly below size on the left.
    return 1 << ((size - 1).bit_length() - 1)


def merkle(items):
    if not items:
        return sha(b"")
    if len(items) == 1:
        return sha(b"\x00" + items[0])
    split = _split(len(items))
    return sha(b"\x01" + merkle(items[:split]) + merkle(items[split:]))


def inclusion(index, size, leaf, siblings):
    """Recover a root from a prehashed leaf and a bottom-up proof path."""
    require(0 <= index < size, "proof index outside block")
    if size == 1:
        require(not siblings, "extra proof siblings")
        return leaf
    require(siblings, "incomplete Merkle path")
    split = _split(size)
    if index < split:
        left = inclusion(index, split, leaf, siblings[:-1])
        return sha(b"\x01" + left + siblings[-1])
    right = inclusion(index - split, size - split, leaf, siblings[:-1])
    return sha(b"\x01" + siblings[-1] + right)

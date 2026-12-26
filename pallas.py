"""Public Pallas operations for the Q3 tally. This code is not constant-time."""

import hashlib
from functools import lru_cache

# Base field and scalar field. The point at infinity is represented by None.
P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
Q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001
Point = tuple[int, int] | None


def _sqrt(n: int) -> int:
    """Tonelli-Shanks for P, where P - 1 has exactly 32 factors of two."""
    if pow(n, (P - 1) // 2, P) != 1:
        raise ValueError("invalid Pallas point")

    odd = (P - 1) >> 32
    c = pow(5, odd, P)
    root = pow(n, (odd + 1) // 2, P)
    t = pow(n, odd, P)
    m = 32
    while t != 1:
        power = t
        for i in range(1, m):
            power = power * power % P
            if power == 1:
                break
        else:
            raise ValueError("invalid Pallas square root")
        factor = pow(c, 1 << (m - i - 1), P)
        c = factor * factor % P
        root = root * factor % P
        t = t * c % P
        m = i
    return root


@lru_cache(maxsize=2048)
def unpack(encoded: bytes) -> Point:
    if len(encoded) != 32:
        raise ValueError("expected a 32-byte Pallas point")
    if encoded == bytes(32):
        return None
    sign, x = divmod(int.from_bytes(encoded, "little"), 1 << 255)
    if x >= P:
        raise ValueError("Pallas x-coordinate out of range")
    y = _sqrt((x**3 + 5) % P)
    return x, (y if y % 2 == sign else P - y)


def pack(point: Point) -> bytes:
    if point is None:
        return bytes(32)
    x, y = point
    return (x | ((y % 2) << 255)).to_bytes(32, "little")


def add(a: Point, b: Point) -> Point:
    if a is None:
        return b
    if b is None:
        return a
    x, y = a
    u, v = b
    if x == u:
        if (y + v) % P == 0:
            return None
        slope = 3 * x * x * pow(2 * y, -1, P) % P
    else:
        slope = (v - y) * pow(u - x, -1, P) % P
    x3 = (slope * slope - x - u) % P
    return x3, (slope * (x - x3) - y) % P


def mul(scalar: int, point: Point) -> Point:
    scalar %= Q
    result = None
    while scalar:
        if scalar & 1:
            result = add(result, point)
        point = add(point, point)
        scalar >>= 1
    return result


# Generator and proof transcript used by the vote SDK for this round.
G = unpack(bytes.fromhex("63c975b884721a8d0ca1707be30c7f0c5f445f3e7c188d3b06d6f128b32355b7"))


def _challenge(points: list[Point]) -> int:
    transcript = b"svote-pd-dleq-v1" + b"".join(map(pack, points))
    message = hashlib.blake2b(transcript, digest_size=32).digest()
    # One 64-byte expand_message_xmd block, decoded as a little-endian scalar.
    domain = b"pallas_XMD:BLAKE2b_SSWU_RO_"
    suffix = domain + bytes([len(domain)])
    b0 = hashlib.blake2b(bytes(128) + message + b"\x00\x40\x00" + suffix).digest()
    b1 = hashlib.blake2b(b0 + b"\x01" + suffix).digest()
    return int.from_bytes(b1, "little") % Q


def verify_share(index: int, proof: bytes, share: Point, c1: Point, commitments: list[Point]):
    """Check a validator's proof of equal discrete logarithms for G and c1."""
    if len(proof) != 64 or not 0 < index < Q or share is None or c1 is None:
        raise ValueError("invalid partial decryption")
    e = int.from_bytes(proof[:32], "little")
    z = int.from_bytes(proof[32:], "little")
    if e >= Q or z >= Q:
        raise ValueError("invalid proof scalar")

    # Evaluate the commitment polynomial at the validator's index.
    key = None
    for coefficient in reversed(commitments):
        key = add(mul(index, key), coefficient)
    r1 = add(mul(z, G), mul(-e, key))
    r2 = add(mul(z, c1), mul(-e, share))
    if e != _challenge([G, key, c1, share, r1, r2]):
        raise ValueError(f"validator decryption proof mismatch at index {index}")


def combine(c1: Point, partials: dict[int, tuple[Point, bytes]], commitments: list[Point]) -> Point:
    """Verify the partial decryptions and interpolate at zero."""
    if len(partials) < len(commitments):
        raise ValueError("insufficient partial decryptions")
    combined = None
    for i, (share, proof) in partials.items():
        verify_share(i, proof, share, c1, commitments)
        weight = 1
        for k in partials:
            if i != k:
                weight = weight * k * pow(k - i, -1, Q) % Q
        combined = add(combined, mul(weight, share))
    return combined


# Search 2**28 public tally units with a single table shared by all four choices.
STEP = 1 << 14


@lru_cache(maxsize=1)
def _baby_steps():
    table = {}
    point = None
    for i in range(STEP):
        table[point] = i
        point = add(point, G)
    return table, mul(-STEP, G)


def solve_weight(point: Point) -> int:
    """Recover the aggregate weight in eighths of a ZEC by baby-step/giant-step."""
    table, step = _baby_steps()
    for k in range(STEP):
        if point in table:
            return k * STEP + table[point]
        point = add(point, step)
    raise ValueError("weight outside the public tally search range")

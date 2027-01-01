from __future__ import annotations

_TABLE = {
    1: (10, ((1, 16),), (), 0),
    2: (16, ((1, 28),), (6, 18), 7),
    3: (26, ((1, 44),), (6, 22), 7),
    4: (18, ((2, 32),), (6, 26), 7),
    5: (24, ((2, 43),), (6, 30), 7),
    6: (16, ((4, 27),), (6, 34), 7),
    7: (18, ((4, 31),), (6, 22, 38), 0),
    8: (22, ((2, 38), (2, 39)), (6, 24, 42), 0),
    9: (22, ((3, 36), (2, 37)), (6, 26, 46), 0),
    10: (26, ((4, 43), (1, 44)), (6, 28, 50), 0),
}
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _generator(degree: int) -> list[int]:
    poly = [1]
    for i in range(degree):
        poly = _poly_mul(poly, [1, _EXP[i]])
    return poly


def _poly_mul(p: list[int], q: list[int]) -> list[int]:
    result = [0] * (len(p) + len(q) - 1)
    for i, a in enumerate(p):
        for j, b in enumerate(q):
            result[i + j] ^= _mul(a, b)
    return result


def _ecc(data: list[int], degree: int) -> list[int]:
    generator = _generator(degree)
    remainder = [0] * degree
    for byte in data:
        factor = byte ^ remainder.pop(0)
        remainder.append(0)
        for i in range(degree):
            remainder[i] ^= _mul(generator[i + 1], factor)
    return remainder


def _data_codewords(payload: bytes, version: int) -> list[int]:
    _, groups, _, _ = _TABLE[version]
    capacity = sum(count * size for count, size in groups)
    bits: list[int] = []

    def put(value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)

    put(0b0100, 4)
    put(len(payload), 16 if version >= 10 else 8)
    for byte in payload:
        put(byte, 8)
    limit = capacity * 8
    if len(bits) > limit:
        raise ValueError("payload too long")
    put(0, min(4, limit - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    pad = (0xEC, 0x11)
    index = 0
    while len(bits) < limit:
        put(pad[index % 2], 8)
        index += 1
    return [
        int("".join(str(bit) for bit in bits[i:i + 8]), 2)
        for i in range(0, limit, 8)
    ]


def _interleaved(payload: bytes, version: int) -> list[int]:
    degree, groups, _, _ = _TABLE[version]
    data = _data_codewords(payload, version)
    blocks = []
    offset = 0
    for count, size in groups:
        for _ in range(count):
            block = data[offset:offset + size]
            offset += size
            blocks.append((block, _ecc(block, degree)))
    result = []
    for i in range(max(len(block) for block, _ in blocks)):
        for block, _ in blocks:
            if i < len(block):
                result.append(block[i])
    for i in range(degree):
        for _, ecc in blocks:
            result.append(ecc[i])
    return result


def _format_bits(mask: int) -> int:
    data = (0b00 << 3) | mask
    remainder = data
    for _ in range(10):
        remainder = (remainder << 1) ^ (
            0x537 if (remainder >> 9) & 1 else 0
        )
    return ((data << 10) | remainder) ^ 0x5412


def _version_bits(version: int) -> int:
    remainder = version
    for _ in range(12):
        remainder = (remainder << 1) ^ (
            0x1F25 if (remainder >> 11) & 1 else 0
        )
    return (version << 12) | remainder


def qr_matrix(text: str, mask: int = 0) -> list[list[bool]]:
    payload = text.encode()
    version = None
    for candidate in sorted(_TABLE):
        _, groups, _, _ = _TABLE[candidate]
        capacity = sum(count * size for count, size in groups)
        header = 20 if candidate >= 10 else 12
        if header + len(payload) * 8 <= capacity * 8:
            version = candidate
            break
    if version is None:
        raise ValueError("payload too long")
    size = version * 4 + 17
    modules: list[list[bool | None]] = [[None] * size for _ in range(size)]

    def set_module(x: int, y: int, dark: bool) -> None:
        if 0 <= x < size and 0 <= y < size:
            modules[y][x] = dark

    def finder(cx: int, cy: int) -> None:
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                dist = max(abs(dx), abs(dy))
                set_module(cx + dx, cy + dy, dist != 2 and dist != 4)

    finder(3, 3)
    finder(size - 4, 3)
    finder(3, size - 4)
    for i in range(size):
        if modules[6][i] is None:
            modules[6][i] = i % 2 == 0
        if modules[i][6] is None:
            modules[i][6] = i % 2 == 0
    centers = _TABLE[version][2]
    for cy in centers:
        for cx in centers:
            if centers and (cx, cy) in (
                (centers[0], centers[0]),
                (centers[0], centers[-1]),
                (centers[-1], centers[0]),
            ):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_module(cx + dx, cy + dy,
                               max(abs(dx), abs(dy)) != 1)
    set_module(8, size - 8, True)
    for i in range(9):
        if modules[8][i] is None:
            modules[8][i] = False
        if modules[i][8] is None:
            modules[i][8] = False
    for i in range(8):
        if modules[8][size - 1 - i] is None:
            modules[8][size - 1 - i] = False
        if modules[size - 1 - i][8] is None:
            modules[size - 1 - i][8] = False
    if version >= 7:
        for i in range(18):
            bit = ((_version_bits(version) >> i) & 1) == 1
            modules[i // 3][size - 11 + i % 3] = bit
            modules[size - 11 + i % 3][i // 3] = bit
    codewords = _interleaved(payload, version)
    bits: list[int] = []
    for byte in codewords:
        for i in range(7, -1, -1):
            bits.append((byte >> i) & 1)
    bits.extend([0] * _TABLE[version][3])
    index = 0
    upward = True
    x = size - 1
    while x > 0:
        if x == 6:
            x -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for y in rows:
            for dx in (0, -1):
                if modules[y][x + dx] is None:
                    bit = bits[index] if index < len(bits) else 0
                    index += 1
                    if mask == 0 and (y + x + dx) % 2 == 0:
                        bit ^= 1
                    elif mask == 1 and y % 2 == 0:
                        bit ^= 1
                    elif mask == 2 and (x + dx) % 3 == 0:
                        bit ^= 1
                    elif mask == 3 and (y + x + dx) % 3 == 0:
                        bit ^= 1
                    elif mask == 4 and (y // 2 + (x + dx) // 3) % 2 == 0:
                        bit ^= 1
                    elif mask == 5:
                        t = y * (x + dx)
                        if t % 2 + t % 3 == 0:
                            bit ^= 1
                    elif mask == 6:
                        t = y * (x + dx)
                        if (t % 2 + t % 3) % 2 == 0:
                            bit ^= 1
                    elif mask == 7 and ((y + x + dx) % 2
                                        + (y * (x + dx)) % 3) % 2 == 0:
                        bit ^= 1
                    modules[y][x + dx] = bit == 1
        upward = not upward
        x -= 2
    fmt = _format_bits(mask)
    for i in range(15):
        bit = ((fmt >> i) & 1) == 1
        if i < 6:
            modules[i][8] = bit
        elif i == 6:
            modules[7][8] = bit
        elif i == 7:
            modules[8][8] = bit
        elif i == 8:
            modules[8][7] = bit
        else:
            modules[8][14 - i] = bit
        if i < 8:
            modules[8][size - 1 - i] = bit
        else:
            modules[size - 15 + i][8] = bit
    modules[size - 8][8] = True
    return [[bool(cell) for cell in row] for row in modules]


def qr_svg(text: str, scale: int = 6, border: int = 4) -> str:
    matrix = qr_matrix(text)
    size = len(matrix)
    total = (size + border * 2) * scale
    path = []
    for y, row in enumerate(matrix):
        for x, dark in enumerate(row):
            if dark:
                px = (x + border) * scale
                py = (y + border) * scale
                path.append(f"M{px} {py}h{scale}v{scale}h-{scale}z")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" '
        f'height="{total}" viewBox="0 0 {total} {total}" role="img">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<path d="{"".join(path)}" fill="#000000"/></svg>'
    )

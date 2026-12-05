"""Minimal zero-dependency QR Code (Byte mode, EC Level M, V1-V20) to PNG."""

import base64
import struct
import zlib

# Version 1..20 -> (ec_codewords_per_block, num_blocks) for Error Correction Level M
_EC_M = {
    1: (10, 1),
    2: (16, 1),
    3: (26, 1),
    4: (18, 2),
    5: (24, 2),
    6: (16, 4),
    7: (18, 4),
    8: (22, 4),
    9: (22, 5),
    10: (26, 5),
    11: (30, 5),
    12: (22, 8),
    13: (22, 9),
    14: (24, 9),
    15: (24, 10),
    16: (28, 10),
    17: (28, 11),
    18: (26, 13),
    19: (26, 14),
    20: (26, 16),
}

_MASK_FNS = (
    lambda r, c: (r + c) % 2 == 0,
    lambda r, c: r % 2 == 0,
    lambda r, c: c % 3 == 0,
    lambda r, c: (r + c) % 3 == 0,
    lambda r, c: (r // 2 + c // 3) % 2 == 0,
    lambda r, c: (r * c) % 2 + (r * c) % 3 == 0,
    lambda r, c: ((r * c) % 2 + (r * c) % 3) % 2 == 0,
    lambda r, c: ((r + c) % 2 + (r * c) % 3) % 2 == 0,
)

_FINDER_PATTERN_A = (1, 0, 1, 1, 1, 0, 1, 0, 0, 0, 0)
_FINDER_PATTERN_B = (0, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1)


def _gf_mul(x: int, y: int) -> int:
    z = 0
    for i in range(7, -1, -1):
        z = (z << 1) ^ ((z >> 7) * 0x11D)
        if (y >> i) & 1:
            z ^= x
    return z


def _rs_divisor(degree: int) -> list[int]:
    result = [0] * (degree - 1) + [1]
    root = 1
    for _ in range(degree):
        for j in range(degree):
            result[j] = _gf_mul(result[j], root)
            if j + 1 < degree:
                result[j] ^= result[j + 1]
        root = _gf_mul(root, 0x02)
    return result


def _rs_remainder(data: bytes | list[int], divisor: list[int]) -> list[int]:
    result = [0] * len(divisor)
    for b in data:
        factor = b ^ result.pop(0)
        result.append(0)
        for i, coef in enumerate(divisor):
            result[i] ^= _gf_mul(coef, factor)
    return result


def _alignment_positions(version: int) -> list[int]:
    if version == 1:
        return []
    size = version * 4 + 17
    num_align = version // 7 + 2
    step = ((version * 4 + num_align * 2 + 1) // (num_align * 2 - 2)) * 2
    return [6] + [size - 7 - (num_align - 2 - i) * step for i in range(num_align - 1)]


def _num_raw_data_modules(version: int) -> int:
    result = (16 * version + 128) * version + 64
    if version >= 2:
        num_align = version // 7 + 2
        result -= (25 * num_align - 10) * num_align - 55
        if version >= 7:
            result -= 36
    return result


def _append_bits(bits: list[int], val: int, length: int) -> None:
    for i in range(length - 1, -1, -1):
        bits.append((val >> i) & 1)


def _encode_data_codewords(data_bytes: bytes, version: int) -> list[int]:
    total_cw = _num_raw_data_modules(version) // 8
    ec_cw, num_blocks = _EC_M[version]
    total_data_cw = total_cw - ec_cw * num_blocks

    bits: list[int] = []
    _append_bits(bits, 0b0100, 4)  # Byte mode
    _append_bits(bits, len(data_bytes), 8 if version < 10 else 16)
    for b in data_bytes:
        _append_bits(bits, b, 8)

    # Terminator and byte alignment
    cap_bits = total_data_cw * 8
    bits.extend([0] * min(4, cap_bits - len(bits)))
    while len(bits) % 8 != 0:
        bits.append(0)

    # Pad codewords
    codewords: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        codewords.append(val)

    pad = 0xEC
    while len(codewords) < total_data_cw:
        codewords.append(pad)
        pad = 0x11 if pad == 0xEC else 0xEC

    # Split into RS blocks and interleave
    num_short = num_blocks - (total_cw % num_blocks)
    short_len = total_cw // num_blocks
    short_data_len = short_len - ec_cw
    divisor = _rs_divisor(ec_cw)

    blocks: list[list[int]] = []
    pos = 0
    for i in range(num_blocks):
        dlen = short_data_len + (0 if i < num_short else 1)
        dat = codewords[pos:pos + dlen]
        pos += dlen
        ecc = _rs_remainder(dat, divisor)
        blocks.append(dat + ecc)

    max_data_len = short_data_len + (0 if num_short == num_blocks else 1)
    interleaved: list[int] = []
    for i in range(max_data_len):
        for j, blk in enumerate(blocks):
            dlen = short_data_len + (0 if j < num_short else 1)
            if i < dlen:
                interleaved.append(blk[i])
    for i in range(ec_cw):
        for j, blk in enumerate(blocks):
            dlen = short_data_len + (0 if j < num_short else 1)
            interleaved.append(blk[dlen + i])
    return interleaved


def _build_function_grid(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = version * 4 + 17
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_fn(r: int, c: int, dark: bool) -> None:
        modules[r][c] = dark
        is_func[r][c] = True

    # Timing patterns
    for i in range(size):
        dark = i % 2 == 0
        set_fn(6, i, dark)
        set_fn(i, 6, dark)

    # Finder patterns + separators
    for cy, cx in ((3, 3), (3, size - 4), (size - 4, 3)):
        for dy in range(-4, 5):
            for dx in range(-4, 5):
                yy, xx = cy + dy, cx + dx
                if 0 <= yy < size and 0 <= xx < size:
                    dist = max(abs(dy), abs(dx))
                    set_fn(yy, xx, dist != 2 and dist != 4)

    # Alignment patterns
    pos = _alignment_positions(version)
    n_align = len(pos)
    for i, cy in enumerate(pos):
        for j, cx in enumerate(pos):
            if (i == 0 and j == 0) or (i == 0 and j == n_align - 1) or (i == n_align - 1 and j == 0):
                continue
            for dy in range(-2, 3):
                for dx in range(-2, 3):
                    set_fn(cy + dy, cx + dx, max(abs(dy), abs(dx)) != 1)

    # Reserve format info cells & dark module
    for i in range(9):
        if i != 6:
            set_fn(8, i, False)
            set_fn(i, 8, False)
    for i in range(8):
        set_fn(8, size - 1 - i, False)
        set_fn(size - 1 - i, 8, False)
    set_fn(size - 8, 8, True)

    # Version info (v >= 7)
    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        bits = (version << 12) | rem
        for i in range(18):
            dark = ((bits >> i) & 1) != 0
            a = size - 11 + (i % 3)
            b = i // 3
            set_fn(a, b, dark)
            set_fn(b, a, dark)

    return modules, is_func


def _place_codewords(modules: list[list[bool]], is_func: list[list[bool]], codewords: list[int]) -> None:
    size = len(modules)
    bit_stream: list[int] = []
    for cw in codewords:
        _append_bits(bit_stream, cw, 8)
    total_bits = len(bit_stream)
    idx = 0

    right = size - 1
    while right >= 1:
        if right == 6:
            right = 5
        upward = ((right + 1) & 2) == 0
        for vert in range(size):
            r = (size - 1 - vert) if upward else vert
            for j in range(2):
                c = right - j
                if not is_func[r][c] and idx < total_bits:
                    modules[r][c] = bit_stream[idx] != 0
                    idx += 1
        right -= 2


def _draw_format_info(modules: list[list[bool]], mask: int) -> None:
    size = len(modules)
    data = (0b00 << 3) | mask  # EC Level M = 00
    rem = data
    for _ in range(10):
        rem = (rem << 1) ^ ((rem >> 9) * 0x537)
    bits = ((data << 10) | rem) ^ 0x5412

    for i in range(6):
        modules[i][8] = ((bits >> i) & 1) != 0
    modules[7][8] = ((bits >> 6) & 1) != 0
    modules[8][8] = ((bits >> 7) & 1) != 0
    modules[8][7] = ((bits >> 8) & 1) != 0
    for i in range(9, 15):
        modules[8][14 - i] = ((bits >> i) & 1) != 0

    for i in range(8):
        modules[8][size - 1 - i] = ((bits >> i) & 1) != 0
    for i in range(8, 15):
        modules[size - 15 + i][8] = ((bits >> i) & 1) != 0
    modules[size - 8][8] = True


def _penalty_score(modules: list[list[bool]]) -> int:
    size = len(modules)
    score = 0

    # N1 & N3 on rows and columns
    for r in range(size):
        run_color = False
        run_len = 0
        history: list[int] = []
        for c in range(size):
            val = 1 if modules[r][c] else 0
            if c == 0 or bool(val) != run_color:
                run_color = bool(val)
                run_len = 1
            else:
                run_len += 1
                if run_len == 5:
                    score += 3
                elif run_len > 5:
                    score += 1
            history.append(val)
            if len(history) > 11:
                history.pop(0)
            if len(history) == 11:
                t = tuple(history)
                if t == _FINDER_PATTERN_A or t == _FINDER_PATTERN_B:
                    score += 40

    for c in range(size):
        run_color = False
        run_len = 0
        history = []
        for r in range(size):
            val = 1 if modules[r][c] else 0
            if r == 0 or bool(val) != run_color:
                run_color = bool(val)
                run_len = 1
            else:
                run_len += 1
                if run_len == 5:
                    score += 3
                elif run_len > 5:
                    score += 1
            history.append(val)
            if len(history) > 11:
                history.pop(0)
            if len(history) == 11:
                t = tuple(history)
                if t == _FINDER_PATTERN_A or t == _FINDER_PATTERN_B:
                    score += 40

    # N2: 2x2 blocks
    for r in range(size - 1):
        row0 = modules[r]
        row1 = modules[r + 1]
        for c in range(size - 1):
            color = row0[c]
            if row0[c + 1] == color and row1[c] == color and row1[c + 1] == color:
                score += 3

    # N4: dark module ratio deviation from 50%
    dark = sum(1 for row in modules for cell in row if cell)
    total = size * size
    k = abs(dark * 20 - total * 10) // total
    score += k * 10
    return score


def encode_qr_matrix(text: str) -> list[list[bool]]:
    """Encode a UTF-8 string into a QR module matrix (True = dark module)."""
    data_bytes = text.encode('utf-8')
    version = None
    for v in range(1, 21):
        total_cw = _num_raw_data_modules(v) // 8
        ec_cw, num_blocks = _EC_M[v]
        data_cw = total_cw - ec_cw * num_blocks
        needed_bits = 4 + (8 if v < 10 else 16) + 8 * len(data_bytes)
        if needed_bits <= data_cw * 8:
            version = v
            break
    if version is None:
        raise ValueError(f"Data too long for QR V1-V20 EC-M ({len(data_bytes)} bytes)")

    codewords = _encode_data_codewords(data_bytes, version)
    base_modules, is_func = _build_function_grid(version)
    _place_codewords(base_modules, is_func, codewords)

    size = len(base_modules)
    best_matrix: list[list[bool]] | None = None
    best_penalty = 1 << 30
    for mask_idx, mask_fn in enumerate(_MASK_FNS):
        cand = [
            [
                (base_modules[r][c] ^ (not is_func[r][c] and mask_fn(r, c)))
                for c in range(size)
            ]
            for r in range(size)
        ]
        _draw_format_info(cand, mask_idx)
        pen = _penalty_score(cand)
        if pen < best_penalty:
            best_penalty = pen
            best_matrix = cand

    assert best_matrix is not None
    return best_matrix


def _png_chunk(tag: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
    return struct.pack('>I', len(payload)) + tag + payload + struct.pack('>I', crc)


def make_qr_png(text: str, target_px: int = 240, border: int = 4) -> bytes:
    """Render a QR code for `text` as an 8-bit grayscale PNG byte string."""
    matrix = encode_qr_matrix(text)
    mod_count = len(matrix)
    total_mods = mod_count + 2 * border
    scale = max(4, target_px // total_mods)
    img_px = total_mods * scale

    white_row = b'\x00' + (b'\xff' * img_px)
    border_rows = white_row * (border * scale)

    dark_run = b'\x00' * scale
    light_run = b'\xff' * scale
    side_pad = b'\xff' * (border * scale)

    raw_rows = [border_rows]
    for row in matrix:
        scanline = b'\x00' + side_pad + b''.join(dark_run if cell else light_run for cell in row) + side_pad
        raw_rows.append(scanline * scale)
    raw_rows.append(border_rows)

    ihdr = struct.pack('>IIBBBBB', img_px, img_px, 8, 0, 0, 0, 0)
    idat = zlib.compress(b''.join(raw_rows), 9)
    return b'\x89PNG\r\n\x1a\n' + _png_chunk(b'IHDR', ihdr) + _png_chunk(b'IDAT', idat) + _png_chunk(b'IEND', b'')


def make_qr_data_uri(text: str, target_px: int = 240, border: int = 4) -> str:
    """Return a `data:image/png;base64,...` URI for `text`."""
    return 'data:image/png;base64,' + base64.b64encode(make_qr_png(text, target_px, border)).decode('ascii')

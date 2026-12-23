"""Pure-Python FastLZ (Level 1 & Level 2) decompressor."""


def decompress(data: bytes, max_out: int = 256 * 1024 * 1024) -> bytes:
    """Decompress a FastLZ Level 1 or Level 2 stream."""
    if not data:
        return b""
    level = (data[0] >> 5) + 1
    out = bytearray()
    n = len(data)
    ctrl = data[0] & 31
    i = 1

    if level == 1:
        while True:
            if ctrl >= 32:
                length = (ctrl >> 5) - 1
                ofs = (ctrl & 31) << 8
                if length == 6:
                    if i >= n:
                        break
                    length += data[i]
                    i += 1
                if i >= n:
                    break
                ofs += data[i]
                i += 1
                ref = len(out) - ofs - 1
                if ref < 0:
                    raise ValueError(f"FastLZ L1 invalid back-reference: {ref}")
                for _ in range(length + 3):
                    out.append(out[ref])
                    ref += 1
            else:
                cnt = ctrl + 1
                out.extend(data[i : i + cnt])
                i += cnt
            if i >= n or len(out) >= max_out:
                break
            ctrl = data[i]
            i += 1
    elif level == 2:
        while True:
            if ctrl >= 32:
                length = (ctrl >> 5) - 1
                ofs = (ctrl & 31) << 8
                if length == 6:
                    while i < n:
                        code = data[i]
                        i += 1
                        length += code
                        if code != 255:
                            break
                if i >= n:
                    break
                code = data[i]
                i += 1
                ofs += code
                if code == 255 and (ctrl & 31) == 31:
                    if i + 1 >= n:
                        break
                    ofs = (data[i] << 8) + data[i + 1] + 8191
                    i += 2
                    ref = len(out) - ofs
                else:
                    ref = len(out) - ofs - 1
                if ref < 0:
                    raise ValueError(f"FastLZ L2 invalid back-reference: {ref}")
                for _ in range(length + 3):
                    out.append(out[ref])
                    ref += 1
            else:
                cnt = ctrl + 1
                out.extend(data[i : i + cnt])
                i += cnt
            if i >= n or len(out) >= max_out:
                break
            ctrl = data[i]
            i += 1
    else:
        raise ValueError(f"Unsupported FastLZ level: {level}")

    return bytes(out)

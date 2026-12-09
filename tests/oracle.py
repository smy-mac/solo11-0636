"""Independent literal-only wire interpreter and fixture generator."""
import zlib


def little(n, width=2):
    return n.to_bytes(width, 'little')


def literal(labels):
    return b''.join(bytes([len(label)]) + label for label in labels) + b'\0'


def frame(body, nq=0, nr=0, magic=b'SNM1', version=1, length=None):
    header = magic + bytes([version]) + little(len(body) + 17 if length is None else length, 4)
    content = header + little(nq) + little(nr) + body
    return content + little(zlib.crc32(content), 4)


def dump(questions, records):
    body = b''.join(literal(name) + little(kind) for name, kind in questions)
    for owner, kind, value in records:
        payload = literal(value) if kind == 1 else value
        body += literal(owner) + little(kind) + little(len(payload)) + payload
    return frame(body, len(questions), len(records), b'SNR1')


def load(data):
    if not 0 < len(data) <= 33554432:
        raise ValueError('invalid stream length')
    messages = []
    while data:
        if len(messages) == 4096 or len(data) < 17 or data[:5] != b'SNR1\x01':
            raise ValueError('invalid header')
        length = int.from_bytes(data[5:9], 'little')
        if not 17 <= length <= min(len(data), 65535):
            raise ValueError('invalid length')
        wire, data = data[:length], data[length:]
        if zlib.crc32(wire[:-4]) != int.from_bytes(wire[-4:], 'little'):
            raise ValueError('invalid checksum')
        cursor = 13
        end = length - 4

        def take(size, limit=end):
            nonlocal cursor
            if cursor + size > limit:
                raise ValueError('truncated field')
            value = wire[cursor:cursor + size]
            cursor += size
            return value

        def number():
            return int.from_bytes(take(2), 'little')

        def name(limit=end):
            start = cursor
            labels = []
            size = take(1, limit)[0]
            while size:
                if size > 63 or len(labels) == 16:
                    raise ValueError('invalid label')
                labels.append(take(size, limit))
                size = take(1, limit)[0]
            if cursor - start > 255:
                raise ValueError('long name')
            return tuple(labels)

        nq, nr = int.from_bytes(wire[9:11], 'little'), int.from_bytes(wire[11:13], 'little')
        if max(nq, nr) > 128:
            raise ValueError('invalid count')
        questions = tuple((name(), number()) for _ in range(nq))
        records = []
        for _ in range(nr):
            owner, kind, size = name(), number(), number()
            stop = cursor + size
            if stop > end or (kind != 1 and size > 4096):
                raise ValueError('invalid payload length')
            value = name(stop) if kind == 1 else take(size)
            if cursor != stop:
                raise ValueError('invalid nested payload')
            records.append((owner, kind, value))
        if cursor != end:
            raise ValueError('extra body')
        messages.append((questions, tuple(records)))
    return messages


# Explicit wire layout, including a backwards pointer into the first question (15)
# and a record owner pointing at the first question's complete name (13).
GOLD_BODY = bytes.fromhex('01 78 03 4c6162 00 0200 01 79 80 0f00 0300 80 0d00 0100 0300 80 0f00')
GOLD_OBJECT = ((((b'x', b'Lab'), 2), ((b'y', b'Lab'), 3)), (((b'x', b'Lab'), 1, (b'Lab',)),))
GOLD = bytes.fromhex(
    '534e4d31012b000000020001000178034c61620002000179800f000300800d0001000300800f002a1e5d43'
)
RAW = dump(*GOLD_OBJECT)

from dataclasses import dataclass
import struct
import zlib

HEADER = struct.Struct('<4sBIHH')
U16 = struct.Struct('<H')
U32 = struct.Struct('<I')
FRAME = 65535
STREAM = 32 * 1024 * 1024
FRAMES = 4096
BLOCK = 65536
ITEMS = 128
OPAQUE = 4096
LABELS = 16
NAME = 255
JUMPS = 8


class FormatError(ValueError):
    def __init__(self, category, offset):
        self.category = category
        self.offset = offset
        super().__init__(f'{category} at {offset}')


@dataclass(frozen=True, slots=True)
class Question:
    name: tuple[bytes, ...]
    type: int


@dataclass(frozen=True, slots=True)
class Record:
    owner: tuple[bytes, ...]
    type: int
    payload: bytes | tuple[bytes, ...]


@dataclass(frozen=True, slots=True)
class Message:
    questions: tuple[Question, ...] = ()
    records: tuple[Record, ...] = ()


def _magic(compressed):
    return b'SNM1' if compressed else b'SNR1'


def _size(name):
    return 1 + sum(1 + len(label) for label in name)


def _validate_name(name):
    if (not isinstance(name, tuple) or len(name) > LABELS
            or any(not isinstance(label, bytes) or not 1 <= len(label) <= 63 for label in name)):
        raise ValueError('invalid name')
    size = _size(name)
    if size > NAME:
        raise ValueError('invalid name')
    return size


def _validate_type(value):
    if type(value) is not int or not 0 <= value <= 65535:
        raise ValueError('invalid type')


def _preflight(message):
    if (not isinstance(message, Message) or not isinstance(message.questions, tuple)
            or not isinstance(message.records, tuple)
            or max(len(message.questions), len(message.records)) > ITEMS):
        raise ValueError('invalid message sections')
    size = HEADER.size + U32.size
    for question in message.questions:
        if not isinstance(question, Question):
            raise ValueError('invalid question')
        _validate_type(question.type)
        size += _validate_name(question.name) + 2
    for record in message.records:
        if not isinstance(record, Record):
            raise ValueError('invalid record')
        _validate_type(record.type)
        size += _validate_name(record.owner) + 4
        if record.type == 1:
            size += _validate_name(record.payload)
        else:
            if not isinstance(record.payload, bytes) or len(record.payload) > OPAQUE:
                raise ValueError('invalid opaque payload')
            size += len(record.payload)
        if size > FRAME:
            raise ValueError('expanded frame exceeds limit')


class CanonicalFrameBuilder:
    """Incremental deterministic SNM1/SNR1 frame writer.

    The encoding logic is identical to :func:`encode`; appending one atomic
    entry at a time lets a planner measure the exact wire length of every
    contiguous prefix without re-encoding the whole segment.
    """

    def __init__(self, *, compressed=True):
        self.compressed = compressed
        self.output = bytearray(HEADER.size)
        self.earliest = {}
        self.questions = 0
        self.records = 0

    def _write_name(self, name):
        output = self.output
        earliest = self.earliest
        compressed = self.compressed
        count = len(name)
        jumps = 0
        target = None
        if compressed:
            for index in range(count):
                suffix = name[index:]
                if _size(suffix) > 3 and suffix in earliest:
                    target, previous_jumps = earliest[suffix]
                    count = index
                    jumps = previous_jumps + 1
                    break
        positions = []
        for label in name[:count]:
            positions.append(len(output))
            output.append(len(label))
            output.extend(label)
        if target is None:
            output.append(0)
        else:
            output.append(128)
            output.extend(U16.pack(target))
        if compressed and jumps < JUMPS:
            for index, position in enumerate(positions):
                earliest.setdefault(name[index:], (position, jumps))

    def add_question(self, question):
        self._write_name(question.name)
        self.output.extend(U16.pack(question.type))
        self.questions += 1

    def add_record(self, record):
        self._write_name(record.owner)
        self.output.extend(U16.pack(record.type))
        length_at = len(self.output)
        self.output.extend(b'\0\0')
        if record.type == 1:
            self._write_name(record.payload)
        else:
            self.output.extend(record.payload)
        U16.pack_into(self.output, length_at, len(self.output) - length_at - 2)
        self.records += 1

    @property
    def wire_length(self):
        """Final frame length for the entries appended so far, CRC included."""
        return len(self.output) + U32.size

    def build(self):
        HEADER.pack_into(self.output, 0, _magic(self.compressed), 1,
                         len(self.output) + 4, self.questions, self.records)
        self.output.extend(U32.pack(zlib.crc32(self.output)))
        return bytes(self.output)


def encode(message, *, compressed=True):
    """Encode one validated object as a deterministic SNM1 or SNR1 frame."""
    _preflight(message)
    builder = CanonicalFrameBuilder(compressed=compressed)
    for question in message.questions:
        builder.add_question(question)
    for record in message.records:
        builder.add_record(record)
    return builder.build()


class _Body:
    def __init__(self, frame, base, compressed):
        self.frame = frame
        self.base = base
        self.compressed = compressed
        self.pos = HEADER.size
        self.end = len(frame) - 4
        self.expanded = HEADER.size + 4
        self.targets = {}

    def fail(self, category, offset):
        raise FormatError(category, self.base + offset)

    def charge(self, size, offset):
        if self.expanded + size > FRAME:
            self.fail('expanded_limit', offset)
        self.expanded += size

    def field(self):
        start = self.pos
        if start + 2 > self.end:
            self.fail('field_bounds', start)
        self.charge(2, start)
        self.pos += 2
        return U16.unpack_from(self.frame, start)[0]

    def name(self, end, *, nested=False):
        start = self.pos
        spans = []
        suffix = ()
        jumps = 0
        wire_size = 1
        while True:
            mark = self.pos
            if mark >= end:
                self.fail('name_bounds', mark)
            token = self.frame[mark]
            self.pos += 1
            if token == 0:
                break
            if 1 <= token <= 63:
                if self.pos + token > end:
                    self.fail('label_bounds', mark)
                wire_size += token + 1
                if len(spans) == LABELS or wire_size > NAME:
                    self.fail('name_limit', mark)
                spans.append((mark, token))
                self.pos += token
                continue
            if token != 128 or not self.compressed:
                self.fail('name_token', mark)
            if self.pos + 2 > end:
                self.fail('pointer', mark)
            target = U16.unpack_from(self.frame, self.pos)[0]
            if target >= mark or target not in self.targets:
                self.fail('pointer', mark)
            suffix, previous_jumps, suffix_size = self.targets[target]
            jumps = previous_jumps + 1
            if jumps > JUMPS:
                self.fail('pointer', mark)
            wire_size += suffix_size - 1
            if len(spans) + len(suffix) > LABELS or wire_size > NAME:
                self.fail('name_limit', mark)
            self.pos += 2
            break
        if nested and self.pos != end:
            self.fail('nested_length', self.pos)
        self.charge(wire_size, start)
        name = tuple(bytes(self.frame[mark + 1:mark + 1 + size]) for mark, size in spans) + suffix
        if self.compressed:
            for index, (mark, size) in enumerate(spans):
                self.targets[mark] = (name[index:], jumps, wire_size)
                wire_size -= size + 1
        return name

    def parse(self):
        expected = U32.unpack_from(self.frame, self.end)[0]
        if zlib.crc32(memoryview(self.frame)[:self.end]) != expected:
            self.fail('crc', self.end)
        _, _, _, questions, records = HEADER.unpack_from(self.frame)
        result_questions = tuple(Question(self.name(self.end), self.field()) for _ in range(questions))
        result_records = []
        for _ in range(records):
            owner = self.name(self.end)
            kind = self.field()
            size_at = self.pos
            size = self.field()
            end = self.pos + size
            if end > self.end:
                self.fail('payload_bounds', size_at)
            if kind == 1:
                payload = self.name(end, nested=True)
            else:
                if size > OPAQUE:
                    self.fail('payload_limit', size_at)
                self.charge(size, size_at)
                payload = bytes(self.frame[self.pos:end])
                self.pos = end
            result_records.append(Record(owner, kind, payload))
        if self.pos != self.end:
            self.fail('body_length', self.pos)
        return Message(result_questions, tuple(result_records))


class Decoder:
    """Synchronous stream decoder. Reset is required after termination."""
    def __init__(self, receiver, *, compressed=True):
        self.compressed = compressed
        self._busy = False
        self.reset(receiver)

    def reset(self, receiver):
        if self._busy:
            raise FormatError('reentry', self.offset)
        if not callable(receiver):
            raise TypeError('receiver must be callable')
        self.receiver = receiver
        self.offset = 0
        self.frames = 0
        self.expanded = 0
        self._state = 'open'
        self._buffer = bytearray()
        self._needed = HEADER.size

    def _require_open(self):
        if self._busy:
            raise FormatError('reentry', self.offset)
        if self._state != 'open':
            raise FormatError(self._state, self.offset)

    def _header(self, base):
        magic, version, size, questions, records = HEADER.unpack(self._buffer)
        for valid, code, offset in (
            (magic == _magic(self.compressed), 'magic', 0),
            (version == 1, 'version', 4),
            (17 <= size <= FRAME, 'frame_length', 5),
            (questions <= ITEMS, 'count_limit', 9),
            (records <= ITEMS, 'count_limit', 11),
        ):
            if not valid:
                raise FormatError(code, base + offset)
        self._needed = size

    def feed(self, chunk):
        self._require_open()
        self._busy = True
        try:
            data = memoryview(chunk).cast('B')
            cursor = 0
            while cursor < len(data):
                base = self.offset - len(self._buffer)
                if self.offset == STREAM:
                    raise FormatError('stream_limit', self.offset)
                if self.frames == FRAMES:
                    raise FormatError('frame_limit', base)
                take = min(self._needed - len(self._buffer), len(data) - cursor, STREAM - self.offset)
                self._buffer.extend(data[cursor:cursor + take])
                cursor += take
                self.offset += take
                if len(self._buffer) != self._needed:
                    continue
                if self._needed == HEADER.size:
                    self._header(base)
                    continue
                body = _Body(self._buffer, base, self.compressed)
                message = body.parse()
                if self.expanded + body.expanded > STREAM:
                    raise FormatError('expanded_stream_limit', base)
                try:
                    self.receiver(message)
                except Exception as error:
                    raise FormatError('receiver', base) from error
                self.expanded += body.expanded
                self.frames += 1
                self._buffer = bytearray()
                self._needed = HEADER.size
        except BaseException:
            self._state = 'failed'
            self._buffer = bytearray()
            raise
        finally:
            self._busy = False

    def finish(self):
        self._require_open()
        if self._buffer or not self.frames:
            self._state = 'failed'
            self._buffer = bytearray()
            raise FormatError('truncated' if self.offset else 'empty', self.offset)
        self._state = 'finished'

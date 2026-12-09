import unittest

from suffix_name_messages import Decoder, FormatError, Message, Question, Record, encode
from oracle import GOLD, GOLD_BODY, GOLD_OBJECT, RAW, dump, frame, little, literal, load


def pointer(offset):
    return b'\x80' + little(offset)


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


def read(data, chunk=65536, compressed=True):
    messages = []
    decoder = Decoder(messages.append, compressed=compressed)
    for start in range(0, len(data), chunk):
        decoder.feed(data[start:start + chunk])
    decoder.finish()
    return messages


class CodecTests(unittest.TestCase):
    def bad(self, data, category, offset=None, *, prior=0):
        for chunk in (1, 7, 65536):
            with self.subTest(chunk=chunk, category=category):
                messages = []
                decoder = Decoder(messages.append)
                with self.assertRaises(FormatError) as caught:
                    for start in range(0, len(data), chunk):
                        decoder.feed(data[start:start + chunk])
                    decoder.finish()
                self.assertEqual(caught.exception.category, category)
                if offset is not None:
                    self.assertEqual(caught.exception.offset, offset)
                self.assertEqual(len(messages), prior)
                with self.assertRaisesRegex(FormatError, '^failed'):
                    decoder.feed(GOLD)

    def test_golden_and_chunking(self):
        self.assertEqual(frame(GOLD_BODY, 2, 1), GOLD)
        self.assertEqual(load(RAW), [GOLD_OBJECT])
        for step in range(1, len(GOLD) + 2):
            message, second = read(GOLD * 2, step)
            self.assertEqual(message, second)
            self.assertEqual(object_tuple(message), GOLD_OBJECT)
            self.assertEqual(encode(message), GOLD)
            self.assertEqual(encode(message, compressed=False), RAW)
        self.assertEqual(read(RAW, 1, False), read(GOLD))

    def test_tie_and_saving(self):
        # Repeating a one-byte label cannot save space. Repeated literals from
        # an alternative wire representation decode, then encode canonically.
        questions = (((b'a',), 0), ((b'a',), 0), ((b'Lab',), 0), ((b'Lab',), 0), ((b'Lab',), 0))
        body = b''.join(literal(name) + little(kind) for name, kind in questions)
        canonical = body[:17] + pointer(23) + b'\0\0' + pointer(23) + b'\0\0'
        self.assertEqual(encode(read(frame(body, 5))[0]), frame(canonical, 5))

    def test_indirect_and_jump_limit(self):
        body = literal((b'Lab',)) + b'\0\0'
        target = 13
        names = [(b'Lab',)]
        for i in range(8):
            item = bytes([i])
            part = b'\x01' + item + pointer(target) + b'\0\0'
            target = 13 + len(body)
            body += part
            names.append((item,) + names[-1])
        message, = read(frame(body, 9))
        self.assertEqual([question.name for question in message.questions], names)
        self.assertEqual(encode(message), frame(body, 9))
        self.bad(frame(body + pointer(target) + b'\0\0', 10), 'pointer', 13 + len(body))
        extended = Message(message.questions + (Question(names[-1], 0),))
        last = b'\x01\x07' + pointer(target - 7) + b'\0\0'
        self.assertEqual(encode(extended), frame(body + last, 10))

    def test_all_bytes_duplicates_opaque_and_root(self):
        labels = tuple(bytes([i]) for i in range(256))
        questions = tuple(((label,), i) for i, label in enumerate(labels[:128]))
        records = tuple(((label,), 2, bytes(range(256))) for label in labels[128:])
        for value in ((questions, records), ((((), 0), ((), 0)), (((), 1, ()), ((), 0, b'')))):
            raw = dump(*value)
            obj, = read(raw, 29, False)
            self.assertEqual(load(raw), [object_tuple(obj)])
            self.assertEqual(encode(obj, compressed=False), raw)
            self.assertEqual(read(encode(obj), 31), [obj])

    def test_header_crc_truncation(self):
        self.bad(b'', 'empty', 0)
        for size in range(1, len(GOLD)):
            self.bad(GOLD[:size], 'truncated', size)
        self.bad(b'BAD!' + GOLD[4:], 'magic', 0)
        self.bad(frame(GOLD_BODY, 2, 1, version=2), 'version', 4)
        self.bad(frame(b'', length=65536), 'frame_length', 5)
        self.bad(frame(b'', nq=129), 'count_limit', 9)
        self.bad(frame(b'', nr=129), 'count_limit', 11)
        self.bad(GOLD + GOLD[:-1] + bytes([GOLD[-1] ^ 1]), 'crc', len(GOLD) * 2 - 4, prior=1)
        self.bad(GOLD + b'x', 'truncated', len(GOLD) + 1, prior=1)

    def test_invalid_pointer_boundaries(self):
        for target in (0, 12, 14, 16, 19, 20, 24, 30, 65535):
            self.bad(frame(GOLD_BODY[:11] + pointer(target) + GOLD_BODY[14:], 2, 1), 'pointer', 24)
        for target in (13, 16):
            # Self/forward candidate in a would-be cycle or unfinished name.
            self.bad(frame(pointer(target) + pointer(13) + b'\0\0', 1), 'pointer', 13)
        self.bad(frame(b'\x01x' + pointer(13) + b'\0\0', 1), 'pointer', 15)
        self.bad(GOLD + frame(pointer(13) + b'\0\0', 1), 'pointer', len(GOLD) + 13, prior=1)
        record = b'\0\x02\0\x05\0\x03Lab\0'
        self.bad(frame(record + pointer(18) + b'\0\x02\0\0\0\0', nr=2), 'pointer', 23)
        self.bad(frame(GOLD_BODY[:16] + pointer(24) + GOLD_BODY[19:], 2, 1), 'pointer', 29)

    def test_bounds_counts_nested_and_budgets(self):
        self.bad(frame(b'\x03ab', 1), 'label_bounds', 13)
        self.bad(frame(b'\xc0', 1), 'name_token', 13)
        self.bad(frame(b'\0', 1), 'field_bounds', 14)
        self.bad(frame(b'x'), 'body_length', 13)
        owner_type = b'\0\x01\0'
        self.bad(frame(owner_type + little(5) + b'\0', nr=1), 'payload_bounds', 16)
        self.bad(frame(owner_type + little(2) + b'\x01x' + b'\0\x02\0\0\0', nr=2), 'name_bounds', 20)
        self.bad(frame(owner_type + little(1) + b'\x80' + b'\0\x02\0\0\0', nr=2), 'pointer', 18)
        self.bad(frame(owner_type + little(2) + b'\0\0', nr=1), 'nested_length', 19)
        self.bad(frame(b'\0\x02\0' + little(4097) + bytes(4097), nr=1), 'payload_limit', 16)
        self.bad(frame(b'\x01x' * 17 + b'\0\0\0', 1), 'name_limit', 45)
        self.bad(frame(literal((b'x' * 63,) * 4) + b'\0\0', 1), 'name_limit', 205)
        name = (b'x' * 63,) * 3 + (b'y' * 61,)
        question = literal(name) + b'\0\0'
        nested = pointer(13) + b'\x01\0\x03\0' + pointer(13)
        self.bad(frame(question * 128 + nested * 128, 128, 128), 'expanded_limit')
        with self.assertRaises(ValueError):
            encode(Message((Question(name, 0),) * 128, (Record(name, 1, name),) * 128))

    def test_stream_budgets(self):
        empty = frame(b'')
        self.bad(empty * 4097, 'frame_limit', 4096 * len(empty), prior=4096)
        name = literal((b'z' * 63,) * 3 + (b'y' * 61,))
        big = frame(name + b'\0\0' + (pointer(13) + b'\0\0') * 127, 128)
        count = (32 * 1024 * 1024) // (17 + 128 * 257)
        self.bad(big * (count + 1), 'expanded_stream_limit', count * len(big), prior=count)

    def test_receiver_terminal_and_reset(self):
        other = []
        first = []
        decoder = Decoder(first.append)
        second = Decoder(other.append)
        decoder.feed(GOLD[:8])
        second.feed(GOLD)
        decoder.feed(GOLD[8:])
        decoder.finish()
        second.finish()
        self.assertEqual(first, other)
        for operation in (lambda: decoder.feed(b''), decoder.finish, lambda: decoder.reset(first.append)):
            def receiver(_message):
                operation()
            decoder.reset(receiver)
            with self.assertRaisesRegex(FormatError, '^receiver at 0') as caught:
                decoder.feed(GOLD)
            self.assertEqual(caught.exception.__cause__.category, 'reentry')
            with self.assertRaisesRegex(FormatError, '^failed'):
                decoder.finish()
        decoder.reset(first.append)
        decoder.feed(GOLD)
        decoder.finish()
        self.assertEqual(first, other * 2)

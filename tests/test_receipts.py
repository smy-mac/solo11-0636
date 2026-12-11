"""Single-receipt ingestion: validity, early rejection and reuse."""
import unittest
import zlib

from oracle import GOLD, GOLD_BODY, GOLD_OBJECT, RAW, frame, literal, little
from suffix_name_messages import Decoder, FormatError
from suffix_name_messages.receipts import ReceiptReceiver, receive_receipt


def pointer(offset):
    return b'\x80' + little(offset)


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


class Source:
    """Forward-only receipt source with optional short reads and logging."""

    def __init__(self, data, short=0, *, size=None):
        self.data = bytes(data)
        self.pos = 0
        self.short = short
        self.declared = len(self.data) if size is None else size
        self.reads = 0
        self.returned = 0
        self.cancelled = 0

    @property
    def size(self):
        return self.declared

    def read(self, size):
        if size <= 0:
            return b''
        self.reads += 1
        if self.short:
            size = min(size, self.short)
        chunk = self.data[self.pos:self.pos + size]
        self.pos += len(chunk)
        self.returned += len(chunk)
        return chunk

    def cancel(self):
        self.cancelled += 1


class FakeQueue:
    """Minimal queue: hands out receipts in order and tracks cancellation."""

    def __init__(self, receipts):
        self.receipts = list(receipts)
        self.next = 0
        self.cancelled = []

    def current(self, short=0):
        index = self.next
        receipt = self.receipts[index]
        source = receipt if isinstance(receipt, Source) else Source(receipt, short)

        def cancel():
            self.cancelled.append(index)
            if self.next == index:
                self.next += 1

        source.cancel = cancel
        return source

    def advance(self):
        self.next += 1


class ReceiptTests(unittest.TestCase):
    def deliver(self, wire, short=0):
        received = []
        receiver = ReceiptReceiver(received.append)
        source = Source(wire, short)
        receiver.receive(source)
        return received, source

    def reject(self, wire, category, offset, *, short=0):
        received = []
        receiver = ReceiptReceiver(received.append)
        source = Source(wire, short)
        with self.assertRaises(FormatError) as caught:
            receiver.receive(source)
        self.assertEqual(caught.exception.category, category)
        self.assertEqual(caught.exception.offset, offset)
        self.assertEqual(received, [])
        self.assertEqual(source.cancelled, 1)
        return source

    def test_accepts_both_v1_representations_under_short_reads(self):
        for wire in (GOLD, RAW):
            for short in (0, 1, 2, 3, 7, 13, 255, 256):
                with self.subTest(magic=wire[:4], short=short):
                    received, source = self.deliver(wire, short)
                    self.assertEqual(len(received), 1)
                    self.assertEqual(object_tuple(received[0]), GOLD_OBJECT)
                    self.assertEqual(source.cancelled, 0)

    def test_matches_streaming_decoder_on_legal_noncanonical_wire(self):
        # Literal representation of names the encoder would instead compress.
        questions = (((b'a',), 0), ((b'a',), 0), ((b'Lab',), 0), ((b'Lab',), 0), ((b'Lab',), 0))
        body = b''.join(literal(name) + little(kind) for name, kind in questions)
        wire = frame(body, 5)
        streamed = []
        decoder = Decoder(streamed.append)
        for start in range(0, len(wire), 5):
            decoder.feed(wire[start:start + 5])
        decoder.finish()
        received, _ = self.deliver(wire)
        self.assertEqual(received, streamed)
        self.assertEqual(len(received), 1)

    def test_pointer_diagnostics_match_decoder(self):
        cases = [
            frame(pointer(13) + b'\0\0', 1),                       # self/forward, no target
            frame(b'\x01x' + pointer(13) + b'\0\0', 1),            # pointer into a label body
            frame(GOLD_BODY[:11] + pointer(24) + GOLD_BODY[14:], 2, 1),
            frame(b'\x80\xff\xff\0\0', 1),
        ]
        for wire in cases:
            with self.subTest(wire=wire.hex()):
                streamed = []
                decoder = Decoder(streamed.append)
                with self.assertRaises(FormatError) as expected:
                    decoder.feed(wire)
                self.reject(wire, expected.exception.category, expected.exception.offset)

    def test_nested_jump_limit_rejected_before_consuming_crc(self):
        body = literal((b'Lab',)) + b'\0\0'
        target = 13
        for i in range(8):
            part = b'\x01' + bytes([i]) + pointer(target) + b'\0\0'
            target = 13 + len(body)
            body += part
        # A ninth reference would exceed the jump limit; the pointer itself is
        # the diagnostic position, well before the CRC field.
        wire = frame(body + pointer(target) + b'\0\0', 10)
        source = self.reject(wire, 'pointer', 13 + len(body))
        self.assertLessEqual(source.returned, 256)

    def test_wire_order_takes_precedence_over_crc(self):
        body = b'\x03ab'  # label claims three bytes, only two remain in frame
        wire = frame(body, 1)
        source = self.reject(wire, 'label_bounds', 13)
        self.assertLessEqual(source.returned, 256)

    def test_bad_crc_points_at_crc_field(self):
        wire = bytearray(GOLD)
        wire[-1] ^= 0x01
        self.reject(bytes(wire), 'crc', len(wire) - 4)

    def test_header_failures(self):
        # Both v1 magics are accepted, so an unknown magic is what is rejected.
        self.reject(b'BAD!\x01' + GOLD[5:], 'magic', 0)
        # The receipt receiver accepts both v1 representations, so the raw
        # magic is honoured and the body is rejected on its own terms.
        raw_with_pointer = b'SNR1\x01' + GOLD[5:]
        self.reject(raw_with_pointer, 'name_token', 24)
        self.reject(frame(GOLD_BODY, 2, 1, version=2), 'version', 4)
        self.reject(frame(b'', length=65536), 'frame_length', 5)
        self.reject(frame(b'', nq=129), 'count_limit', 9)
        self.reject(frame(b'', nr=129), 'count_limit', 11)
        # Declared total disagrees with the trusted receipt size.
        wire = bytearray(GOLD)
        wire[5:9] = little(len(GOLD) + 1, 4)
        wire[-4:] = little(zlib.crc32(wire[:-4]), 4)
        self.reject(bytes(wire), 'frame_length', 5)

    def test_source_ending_early_reports_actual_end(self):
        for stop in (1, 5, 13, 20, len(GOLD) - 1):
            with self.subTest(stop=stop):
                received = []
                receiver = ReceiptReceiver(received.append)
                source = Source(GOLD[:stop], size=len(GOLD))
                with self.assertRaises(FormatError) as caught:
                    receiver.receive(source)
                self.assertEqual(caught.exception.category, 'truncated')
                self.assertEqual(caught.exception.offset, stop)
                self.assertEqual(received, [])
                self.assertEqual(source.cancelled, 1)

    def test_trusted_size_outside_v1_range(self):
        for size in (0, 16, 65536):
            with self.subTest(size=size):
                received = []
                source = Source(GOLD, size=size)
                with self.assertRaises(FormatError) as caught:
                    ReceiptReceiver(received.append).receive(source)
                self.assertEqual(caught.exception.category, 'frame_length')
                self.assertEqual(caught.exception.offset, 5)
                self.assertEqual(received, [])
                self.assertEqual(source.cancelled, 1)
                self.assertEqual(source.reads, 0)

    def test_success_then_failures_then_success(self):
        delivered = []
        receiver = ReceiptReceiver(delivered.append)
        bad_crc = GOLD[:-4] + b'\x00\x00\x00\x00'
        early = Source(GOLD[:20], size=len(GOLD))
        queue = FakeQueue([GOLD, bad_crc, early, GOLD])

        receiver.receive(queue.current())
        queue.advance()
        self.assertEqual(len(delivered), 1)

        with self.assertRaises(FormatError) as caught:
            receiver.receive(queue.current())
        self.assertEqual(caught.exception.category, 'crc')
        self.assertEqual(queue.cancelled, [1])

        with self.assertRaises(FormatError) as caught:
            receiver.receive(queue.current())
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.offset, 20)
        self.assertEqual(queue.cancelled, [1, 2])

        receiver.receive(queue.current())
        # Cancel advances past each rejected receipt.
        self.assertEqual(queue.next, 3)
        self.assertEqual(queue.cancelled, [1, 2])
        self.assertEqual(len(delivered), 2)
        self.assertEqual(object_tuple(delivered[0]), GOLD_OBJECT)
        self.assertEqual(object_tuple(delivered[1]), GOLD_OBJECT)
        self.assertEqual(delivered[0], delivered[1])

    def test_pointer_table_does_not_leak_between_receipts(self):
        delivered = []
        receiver = ReceiptReceiver(delivered.append)
        receiver.receive(Source(GOLD))
        # Offset 13 was a valid target in the previous receipt only.
        self.reject(frame(pointer(13) + b'\0\0', 2), 'pointer', 13)
        self.assertEqual(len(delivered), 1)

    def test_handler_failure_is_reported_and_recoverable(self):
        def handler(_message):
            raise RuntimeError('directory processor failed')

        receiver = ReceiptReceiver(handler)
        source = Source(GOLD)
        with self.assertRaises(FormatError) as caught:
            receiver.receive(source)
        self.assertEqual(caught.exception.category, 'receiver')
        self.assertEqual(caught.exception.offset, 0)
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        self.assertEqual(source.cancelled, 0)

        delivered = []
        receiver.handler = delivered.append
        receiver.receive(Source(GOLD))
        self.assertEqual(len(delivered), 1)
        self.assertEqual(object_tuple(delivered[0]), GOLD_OBJECT)

    def test_reentry_fails_without_reading_new_source(self):
        receiver = None
        nested = Source(GOLD)

        def handler(_message):
            with self.assertRaises(FormatError) as caught:
                receiver.receive(nested)
            self.assertEqual(caught.exception.category, 'reentry')
            self.assertEqual(caught.exception.offset, 0)

        receiver = ReceiptReceiver(handler)
        receiver.receive(Source(GOLD))
        self.assertEqual(nested.reads, 0)
        self.assertEqual(nested.cancelled, 0)

    def test_never_reads_the_next_receipt(self):
        # The source physically holds two receipts but the trusted size covers
        # only the first.  Delivery must stop exactly at that boundary.
        source = Source(GOLD + GOLD, size=len(GOLD))
        delivered = []
        ReceiptReceiver(delivered.append).receive(source)
        self.assertEqual(source.returned, len(GOLD))
        self.assertEqual(source.pos, len(GOLD))
        self.assertEqual(len(delivered), 1)
        # The remaining bytes are still available for the next receipt.
        self.assertEqual(source.data[source.pos:], GOLD)

    def test_random_chunking_is_delivery_invariant(self):
        import random
        rng = random.Random(99)
        reference = []
        ReceiptReceiver(reference.append).receive(Source(GOLD))
        for _ in range(50):
            delivered = []
            receiver = ReceiptReceiver(delivered.append)

            class RandomSource(Source):
                def read(self, size):
                    return super().read(rng.randrange(1, size + 1))

            source = RandomSource(GOLD)
            receiver.receive(source)
            self.assertEqual(delivered, reference)
            self.assertEqual(source.returned, len(GOLD))

    def test_convenience_wrapper(self):
        delivered = []
        message = receive_receipt(Source(GOLD), delivered.append)
        self.assertEqual(delivered, [message])
        self.assertEqual(object_tuple(message), GOLD_OBJECT)

    def test_random_mutations_match_decoder_under_short_reads(self):
        # Any short-read pattern must not change delivery or diagnostics.  The
        # comparison uses CRC-valid receipts: the streaming decoder validates
        # the checksum before the body, while a receipt receiver deliberately
        # decides body violations first (wire order) and never waits for CRC.
        import random
        rng = random.Random(620513)
        bases = [GOLD, RAW, frame(GOLD_BODY, 2, 1), frame(literal((b'a',) * 10) + b'\0\0', 1)]
        for trial in range(300):
            wire = bytearray(rng.choice(bases))
            for _ in range(rng.randrange(1, 4)):
                wire[rng.randrange(13, len(wire) - 4)] = rng.randrange(256)
            wire[-4:] = little(zlib.crc32(wire[:-4]), 4)
            wire = bytes(wire)

            streamed = []
            decoder = Decoder(streamed.append, compressed=wire[:4] == b'SNM1')
            try:
                decoder.feed(wire)
                decoder.finish()
                expected = ('ok', streamed)
            except FormatError as error:
                expected = (error.category, error.offset)

            for short in (0, 1, 2, 5, 13, 256):
                received = []
                source = Source(wire, short=short)
                try:
                    ReceiptReceiver(received.append).receive(source)
                    actual = ('ok', received)
                except FormatError as error:
                    actual = (error.category, error.offset)
                with self.subTest(trial=trial, short=short, wire=wire.hex()):
                    self.assertEqual(actual, expected)

    def test_short_reads_do_not_change_diagnostics(self):
        # A body violation must produce the same category/offset at any chunking.
        wire = frame(b'\x03ab', 1)
        outcomes = set()
        for short in (0, 1, 2, 3, 7, 256):
            received = []
            source = Source(wire, short=short)
            try:
                ReceiptReceiver(received.append).receive(source)
            except FormatError as error:
                outcomes.add((error.category, error.offset, source.cancelled, len(received)))
        self.assertEqual(outcomes, {('label_bounds', 13, 1, 0)})


if __name__ == '__main__':
    unittest.main()

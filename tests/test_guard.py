"""Regression for the opt-in question-free SNM1 encoding and acceptance.

Wire data here is assembled independently from the production encoder using
the small oracle helpers (explicit bytes and offsets).  The suite covers:

* the fixed A/B delivery-capacity fixture and the <= 317 byte protocol tool;
* direct and transitive (indirect) question-name dependency rejection with
  exact stream-global pointer offsets and chunk invariance;
* diagnostic priority for pre-existing v1 format/budget errors;
* acceptance of other producers' compliant representations, including legal
  non-canonical ones and clean owner/payload reference chains;
* opaque (type != 1) payloads that merely contain pointer-shaped bytes;
* deliver-before-reject, stream death, explicit reset/rebind and redelivery;
* the additive ``--safe`` CLI surface.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from oracle import frame, little, literal
from suffix_name_messages import (
    Decoder,
    FormatError,
    GuardedDecoder,
    Message,
    Question,
    Record,
    SafeDecoder,
    encode,
    encode_safe,
)

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable or 'python3', '-B', '-m', 'suffix_name_messages']
CAPACITY_TOOL = ROOT / 'tools' / 'verify_capacity.py'


def pointer(offset):
    """Wire notation for a backwards suffix pointer: ``80`` + u16 offset."""
    return b'\x80' + little(offset)

A = (b'A' * 32,)
B = (b'B' * 32,)
CAPACITY_LIMIT = 317


def fixture_messages():
    records = (
        Record(A, 1, A),
        Record((), 1, A),
        Record((), 1, A),
        Record((), 1, A),
        Record(B, 2, b''),
    )
    return (
        Message((Question(A, 1), Question(B, 1)), records),
        Message((Question(B, 1),), records),
    )


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


def read_all(data, decoder_factory, chunk=65536):
    received = []
    decoder = decoder_factory(received.append)
    for start in range(0, len(data), chunk):
        decoder.feed(data[start:start + chunk])
    decoder.finish()
    return received


# ---------------------------------------------------------------------------
# Independently constructed hostile / compliant wire frames
# ---------------------------------------------------------------------------

def direct_dependency_frame():
    """One question Q=(Q,), one type-1 record whose payload points at Q's label.

    Layout (offsets are zero-based from the stream start):
      13 .. 15  question name ``01 51 00`` (literal label length mark at 13)
      16 .. 17  question type ``01 00``
      18        record owner root terminator ``00``
      19 .. 20  record type ``01 00``
      21 .. 22  payload length ``03 00``
      23        payload pointer marker ``80``            <- offending token
      24 .. 25  pointer target ``0d 00`` (offset 13)
    """
    question = literal((b'Q',)) + little(1)
    record = b'\x00' + little(1) + little(3) + pointer(13)
    data = frame(question + record, 1, 1)
    return data, 23


def indirect_dependency_frame():
    """Payload -> owner literal label whose full suffix -> question name.

    Question ``(x, Lab)`` leaves the ``(Lab,)`` suffix target at offset 15.
    The record owner ``(own, Lab)`` is ``03 own`` (length mark at 22) followed
    by ``80 0f 00`` (marker at 26) referencing the question suffix at 15; the
    owner's registered target at 22 therefore carries a tainted closure.
    The type-1 payload is the single pointer ``80 16 00`` to owner mark 22;
    its marker sits at offset 33 and is the diagnostic location.
    """
    question = literal((b'x', b'Lab')) + little(1)
    owner = b'\x03own' + pointer(15)
    record = owner + little(1) + little(3) + pointer(22)
    data = frame(question + record, 1, 1)
    return data, 33


GOOD_SHIFT_FRAME = frame(literal((b'ok',)) + little(0), 1, 0)


class BodyBuilder:
    """Assemble a v1 body while recording stream-global marker offsets."""

    def __init__(self):
        self.b = bytearray()

    def u16(self, value):
        self.b += little(value)

    def raw(self, chunk):
        self.b += chunk

    def literal_name(self, labels):
        mark = 13 + len(self.b)
        self.b += literal(labels)
        return mark

    def label_prefix(self, labels):
        mark = 13 + len(self.b)
        for label in labels:
            self.b += bytes((len(label),)) + label
        return mark

    def pointer(self, target):
        mark = 13 + len(self.b)
        self.b += pointer(target)
        return mark

    def emit(self, nq=0, nr=0):
        return frame(bytes(self.b), nq, nr)


def clean_owner_reference_frame():
    """Payload points at a literal owner label whose closure is fully clean."""
    question = literal((b'q',)) + little(1)
    owner = literal((b'own',))
    record = owner + little(1) + little(3) + pointer(18)
    return frame(question + record, 1, 1)


def payload_chain_frame():
    """Two type-1 records; the second payload extends the first payload name."""
    first_payload = literal((b'Chain',))
    first_record = b'\x00' + little(1) + little(len(first_payload)) + first_payload
    second_payload = b'\x01x' + pointer(18)
    second_record = b'\x00' + little(1) + little(len(second_payload)) + second_payload
    return frame(first_record + second_record, 0, 2)


def clean_transitive_owner_chain_frame():
    """Payload -> clean owner literal -> earlier clean type-1 payload target."""
    builder = BodyBuilder()
    # Record 1: root owner, type 1, payload (Chain,) literal at P.
    builder.raw(b'\x00')
    builder.u16(1)
    chain_name = literal((b'Chain',))
    builder.u16(len(chain_name))
    payload_target = builder.literal_name((b'Chain',))
    # Record 2: owner (own, Chain) = literal 'own' + pointer to P (clean).
    owner_mark = builder.label_prefix((b'own',))
    builder.pointer(payload_target)
    builder.u16(1)
    builder.u16(3)
    payload_marker = builder.pointer(owner_mark)
    data = builder.emit(0, 2)
    return data, payload_marker, owner_mark, payload_target


def opaque_pointer_like_frame():
    weird = b'\x80\x0d\x00\x01\x02\x03\x80\xff\xff'
    body = (b'\x00' + little(65535) + little(len(weird)) + weird
            + b'\x00' + little(2) + little(0)
            + b'\x00' + little(1) + little(len(literal((b'z',)))) + literal((b'z',)))
    return frame(body, 0, 3)


def mega_budget_with_dependency_frame():
    """128 max-size questions + 128 records whose payloads point at question 13.

    The frame simultaneously contains dependency violations and an
    expanded-frame budget overflow; ordinary parsing must report the budget
    error first.
    """
    big_name = (b'z' * 63,) * 3 + (b'y' * 61,)
    question = literal(big_name) + b'\x00\x00'
    nested = pointer(13) + b'\x01\x00\x03\x00' + pointer(13)
    return frame(question * 128 + nested * 128, 128, 128)


# ---------------------------------------------------------------------------
# Capacity fixture and shipped protocol tool
# ---------------------------------------------------------------------------

class CapacityFixtureTests(unittest.TestCase):
    def test_legacy_encoding_sizes_are_the_specified_130_and_125(self):
        first, second = fixture_messages()
        self.assertEqual(len(encode(first)), 130)
        self.assertEqual(len(encode(second)), 125)

    def test_safe_encoding_meets_317_and_preserves_objects(self):
        first, second = fixture_messages()
        safe_first = encode(first, safe=True)
        safe_second = encode_safe(second)
        # The only extra clean literal copy in message 1 is its first A
        # payload (34 literal bytes versus a 3-byte pointer: +31 over 130).
        # Message 2 already has a clean A literal as its first record owner,
        # so its canonical 125-byte layout is compliant as produced.
        self.assertEqual((len(safe_first), len(safe_second)), (161, 125))
        total = len(safe_first) + len(safe_second)
        self.assertLessEqual(total, CAPACITY_LIMIT)
        self.assertEqual(total, 286)

        stream = safe_first + safe_second
        originals = (first, second)
        for chunk in (1, 7, 64, 65536):
            with self.subTest(chunk=chunk):
                guarded = read_all(stream, SafeDecoder, chunk)
                plain = read_all(stream, Decoder, chunk)
                self.assertEqual([object_tuple(m) for m in guarded],
                                 [object_tuple(m) for m in originals])
                self.assertEqual([object_tuple(m) for m in plain],
                                 [object_tuple(m) for m in originals])
                self.assertEqual(guarded, plain)
        # Standard v1 framing: magic/version/length/CRC all valid.
        for data in (safe_first, safe_second):
            self.assertEqual(data[:4], b'SNM1')
            self.assertEqual(data[4], 1)
            self.assertEqual(int.from_bytes(data[5:9], 'little'), len(data))
            import zlib
            self.assertEqual(zlib.crc32(data[:-4]) & 0xffffffff,
                             int.from_bytes(data[-4:], 'little'))

    def test_safe_alias_api(self):
        first, _ = fixture_messages()
        self.assertEqual(encode(first, guarded=True), encode(first, safe=True))
        decoder = Decoder([].append, guarded=True)
        self.assertTrue(decoder.safe)
        self.assertIs(GuardedDecoder, SafeDecoder)
        self.assertTrue(issubclass(SafeDecoder, Decoder))

    def test_shipped_capacity_protocol_three_fresh_rounds(self):
        completed = subprocess.run(
            [sys.executable or 'python3', '-B', str(CAPACITY_TOOL)],
            cwd=str(ROOT), capture_output=True, timeout=180)
        self.assertEqual(completed.returncode, 0, completed.stderr.decode())
        report = json.loads(completed.stdout.decode().strip().splitlines()[-1])
        self.assertEqual(report['kind'], 'snm-safe-capacity')
        self.assertEqual(report['measured_rounds'], 3)
        self.assertEqual(len(report['rounds']), 3)
        self.assertTrue(report['deterministic'])
        self.assertEqual(report['measured_totals'], [286, 286, 286])
        self.assertLessEqual(report['max_total_bytes'], CAPACITY_LIMIT)
        self.assertTrue(report['passed'])
        for round_report in report['rounds']:
            self.assertEqual(round_report['legacy_frame_bytes'], [130, 125])
            self.assertEqual(round_report['safe_frame_bytes'], [161, 125])
            self.assertTrue(round_report['checks_passed'])


# ---------------------------------------------------------------------------
# Direct and indirect dependency rejection
# ---------------------------------------------------------------------------

class DependencyRejectionTests(unittest.TestCase):
    def test_direct_dependency_is_rejected_at_payload_pointer(self):
        data, marker = direct_dependency_frame()
        self.assertEqual(data[marker], 0x80)
        self.assertEqual(int.from_bytes(data[marker + 1:marker + 3], 'little'), 13)

        # Ordinary v1 decoding accepts the frame and reconstructs the name.
        plain = read_all(data, Decoder)
        self.assertEqual(
            object_tuple(plain[0]),
            (( ((b'Q',), 1), ), ( ((), 1, (b'Q',)), )))

        for chunk in (1, 2, 7, 13, 65536):
            with self.subTest(chunk=chunk):
                received = []
                decoder = SafeDecoder(received.append)
                with self.assertRaises(FormatError) as caught:
                    for start in range(0, len(data), chunk):
                        decoder.feed(data[start:start + chunk])
                    decoder.finish()
                error = caught.exception
                self.assertEqual(error.category, 'dependency')
                self.assertEqual(error.offset, marker)
                self.assertEqual(str(error), f'dependency at {marker}')
                self.assertEqual(received, [])
                with self.assertRaisesRegex(FormatError, '^failed'):
                    decoder.feed(data)

    def test_stock_legacy_130_frame_is_rejected_at_first_payload_pointer(self):
        first, _ = fixture_messages()
        legacy = encode(first)
        # Offset 92 is the R1 type-1 payload's own 0x80, targeting the
        # question A literal length byte at offset 13.
        self.assertEqual(legacy[92], 0x80)
        self.assertEqual(int.from_bytes(legacy[93:95], 'little'), 13)
        received = []
        decoder = SafeDecoder(received.append)
        with self.assertRaises(FormatError) as caught:
            decoder.feed(legacy)
        self.assertEqual(caught.exception.category, 'dependency')
        self.assertEqual(caught.exception.offset, 92)
        self.assertEqual(received, [])

    def test_indirect_dependency_rejected_at_payload_pointer(self):
        data, marker = indirect_dependency_frame()
        self.assertEqual(data[marker], 0x80)
        self.assertNotEqual(marker, 26)  # not the owner's introducing pointer
        # The frame is CRC-valid and passes ordinary v1 decoding, including
        # the transitive reconstruction through the owner suffix.
        plain = read_all(data, Decoder)
        self.assertEqual(plain[0].records[0].payload, (b'own', b'Lab'))

        for chunk in (1, 2, 3, 5, 7, 11, 13, 37, 65536):
            with self.subTest(chunk=chunk):
                received = []
                decoder = SafeDecoder(received.append)
                with self.assertRaises(FormatError) as caught:
                    for start in range(0, len(data), chunk):
                        decoder.feed(data[start:start + chunk])
                    decoder.finish()
                self.assertEqual(caught.exception.category, 'dependency')
                self.assertEqual(caught.exception.offset, marker)
                self.assertEqual(received, [])

    def test_indirect_offset_is_stream_global_after_prior_frame(self):
        bad, marker = indirect_dependency_frame()
        stream = GOOD_SHIFT_FRAME + bad
        received = []
        decoder = SafeDecoder(received.append)
        with self.assertRaises(FormatError) as caught:
            decoder.feed(stream)
        expected = len(GOOD_SHIFT_FRAME) + marker
        self.assertEqual(caught.exception.category, 'dependency')
        self.assertEqual(caught.exception.offset, expected)  # 56
        # The earlier legal frame was delivered exactly once.
        self.assertEqual(len(received), 1)
        self.assertEqual(object_tuple(received[0]),
                         object_tuple(read_all(GOOD_SHIFT_FRAME, Decoder)[0]))

        # Chunking the combined stream yields the same global diagnostic.
        for chunk in (1, 7, 65536):
            received2 = []
            decoder2 = SafeDecoder(received2.append)
            with self.assertRaises(FormatError) as caught2:
                for start in range(0, len(stream), chunk):
                    decoder2.feed(stream[start:start + chunk])
            self.assertEqual(caught2.exception.offset, expected)
            self.assertEqual(len(received2), 1)

    def test_existing_format_and_budget_diagnostics_keep_priority(self):
        bad, marker = indirect_dependency_frame()

        # Corrupt CRC: CRC diagnostic wins over the dependency violation.
        crc_bad = bytearray(bad)
        crc_bad[-1] ^= 0xFF
        crc_bad = bytes(crc_bad)
        with self.assertRaises(FormatError) as caught:
            SafeDecoder(lambda _m: None).feed(crc_bad)
        self.assertEqual(caught.exception.category, 'crc')
        self.assertEqual(caught.exception.offset, len(bad) - 4)

        # Extra body byte: body_length points at the first extra byte.
        question = literal((b'x', b'Lab')) + little(1)
        owner = b'\x03own' + pointer(15)
        record = owner + little(1) + little(3) + pointer(22)
        extra = frame(question + record + b'Z', 1, 1)
        with self.assertRaises(FormatError) as caught:
            SafeDecoder(lambda _m: None).feed(extra)
        self.assertEqual(caught.exception.category, 'body_length')
        self.assertEqual(caught.exception.offset, extra.index(b'Z'))
        self.assertGreater(extra.index(b'Z'), marker)

        # A frame that overflows the per-frame expanded budget while also
        # carrying dependency violations reports the budget error first,
        # under both the ordinary and the guarded decoder.
        mega = mega_budget_with_dependency_frame()
        for factory in (Decoder, SafeDecoder):
            with self.subTest(factory=factory.__name__):
                with self.assertRaises(FormatError) as caught:
                    read_all(mega, factory, chunk=1)
                self.assertEqual(caught.exception.category, 'expanded_limit')


# ---------------------------------------------------------------------------
# Interoperability with other producers and non-canonical representations
# ---------------------------------------------------------------------------

class InteroperabilityTests(unittest.TestCase):
    def test_accepts_legacy_producer_compliant_second_message(self):
        _, second = fixture_messages()
        legacy = encode(second)  # 125-byte historical encoding
        self.assertEqual(len(legacy), 125)
        guarded = read_all(legacy, SafeDecoder)
        self.assertEqual([object_tuple(m) for m in guarded], [object_tuple(second)])

    def test_accepts_all_literal_noncanonical_snm1(self):
        message = Message(
            (Question((b'q', b'x'), 1),),
            (Record((b'owner',), 1, (b'pay', b'name')),))
        question_wire = literal(message.questions[0].name) + little(1)
        payload_wire = literal(message.records[0].payload)
        body = (question_wire
                + literal(message.records[0].owner)
                + little(1) + little(len(payload_wire)) + payload_wire)
        # SNM1 magic with an entirely literal body is legal v1 and a
        # non-canonical choice (the greedy encoder would use pointers).
        data = frame(body, 1, 1, magic=b'SNM1')
        plain = read_all(data, Decoder)
        guarded = read_all(data, SafeDecoder)
        self.assertEqual(object_tuple(plain[0]), object_tuple(message))
        self.assertEqual(object_tuple(guarded[0]), object_tuple(message))

    def test_accepts_payload_pointer_to_clean_owner_label(self):
        data = clean_owner_reference_frame()
        plain = read_all(data, Decoder)
        self.assertEqual(plain[0].records[0].payload, (b'own',))
        guarded = read_all(data, SafeDecoder, chunk=1)
        self.assertEqual(guarded[0].records[0].payload, (b'own',))

    def test_accepts_payload_reference_chain_to_earlier_payload(self):
        data = payload_chain_frame()
        expected = Message((), (
            Record((), 1, (b'Chain',)),
            Record((), 1, (b'x', b'Chain')),))
        guarded = read_all(data, SafeDecoder, chunk=7)
        self.assertEqual(object_tuple(guarded[0]), object_tuple(expected))

    def test_accepts_transitive_clean_owner_chain(self):
        data, payload_marker, owner_mark, payload_target = clean_transitive_owner_chain_frame()
        self.assertEqual(data[payload_marker], 0x80)
        self.assertEqual(int.from_bytes(data[payload_marker + 1:payload_marker + 3], 'little'),
                         owner_mark)
        guarded = read_all(data, SafeDecoder)
        # Record 2's owner itself is (own, Chain) via the clean payload target;
        # its type-1 payload points at that owner's literal label mark and
        # expands to the same tuple without ever reaching a question name.
        self.assertEqual(guarded[0].records[1].owner, (b'own', b'Chain'))
        self.assertEqual(guarded[0].records[1].payload, (b'own', b'Chain'))
        # The clean root target is the earlier type-1 payload literal mark.
        self.assertGreater(owner_mark, payload_target)

    def test_opaque_payloads_with_pointer_like_bytes_are_uninterpreted(self):
        data = opaque_pointer_like_frame()
        plain = read_all(data, Decoder)
        guarded = read_all(data, SafeDecoder, chunk=3)
        for decoded in (plain, guarded):
            records = decoded[0].records
            self.assertEqual(len(records), 3)
            self.assertEqual(records[0].type, 65535)
            self.assertEqual(records[0].payload,
                             b'\x80\x0d\x00\x01\x02\x03\x80\xff\xff')
            self.assertEqual(records[1].type, 2)
            self.assertEqual(records[1].payload, b'')
            self.assertEqual(records[2].type, 1)
            self.assertEqual(records[2].payload, (b'z',))


# ---------------------------------------------------------------------------
# Delivery ordering, stream death, reset and redelivery
# ---------------------------------------------------------------------------

class DeliveryLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.good_message = Message((Question((b'ok',), 1),),
                                    (Record((), 1, (b'ok',)),))
        self.good_frame = encode(self.good_message, safe=True)
        self.bad_frame, self.bad_marker = indirect_dependency_frame()

    def test_deliver_before_reject_then_reset_rebinds_and_redelivers(self):
        stream = self.good_frame + self.bad_frame
        received = []
        decoder = SafeDecoder(received.append)

        with self.assertRaises(FormatError) as caught:
            decoder.feed(stream)
        self.assertEqual(caught.exception.category, 'dependency')
        self.assertEqual(caught.exception.offset, len(self.good_frame) + self.bad_marker)
        # The legal frame was delivered once before the rejection.
        self.assertEqual(len(received), 1)
        self.assertEqual(object_tuple(received[0]), object_tuple(self.good_message))

        # The same stream cannot continue: feed and finish both report failed.
        with self.assertRaisesRegex(FormatError, '^failed'):
            decoder.feed(self.good_frame)
        with self.assertRaisesRegex(FormatError, '^failed'):
            decoder.finish()

        # Explicit reset with a rebound receiver starts at offset zero and
        # keeps the selected acceptance rule.
        rebound = []
        decoder.reset(rebound.append)
        self.assertEqual(decoder.offset, 0)
        self.assertEqual(decoder.frames, 0)
        self.assertTrue(decoder.safe)
        decoder.feed(self.good_frame)
        decoder.finish()
        self.assertEqual([object_tuple(m) for m in rebound],
                         [object_tuple(self.good_message)])

        # A fresh reset/rebind on the same decoder diagnoses the bad frame at
        # a new zero-based offset and still applies the safe rule.
        rebound_bad = []
        decoder.reset(rebound_bad.append)
        with self.assertRaises(FormatError) as caught2:
            decoder.feed(self.bad_frame)
        self.assertEqual(caught2.exception.category, 'dependency')
        self.assertEqual(caught2.exception.offset, self.bad_marker)
        self.assertEqual(rebound_bad, [])

        # Another reset allows a clean multi-frame stream to be delivered.
        again = []
        decoder.reset(again.append)
        decoder.feed(self.good_frame + self.good_frame)
        decoder.finish()
        self.assertEqual(len(again), 2)

    def test_truncation_after_delivery_then_reset_redelivers(self):
        received = []
        decoder = SafeDecoder(received.append)
        decoder.feed(self.good_frame)
        self.assertEqual(len(received), 1)
        partial = self.bad_frame[:10]
        decoder.feed(partial)  # header not even complete: buffered, no error yet
        with self.assertRaises(FormatError) as caught:
            decoder.finish()
        self.assertEqual(caught.exception.category, 'truncated')
        self.assertEqual(caught.exception.offset, len(self.good_frame) + len(partial))
        self.assertEqual(len(received), 1)

        rebound = []
        decoder.reset(rebound.append)
        decoder.feed(self.good_frame)
        decoder.finish()
        self.assertEqual(len(rebound), 1)
        self.assertEqual(object_tuple(rebound[0]), object_tuple(self.good_message))

    def test_receiver_exception_preserves_prior_delivery_and_kills_stream(self):
        second_good = encode(Message((Question((b'two',), 1),),
                                      (Record((), 1, (b'two',)),)), safe=True)
        delivered = []

        def receiver(message):
            delivered.append(message)
            if len(delivered) == 2:
                raise RuntimeError('record processor unavailable')

        decoder = SafeDecoder(receiver)
        with self.assertRaises(FormatError) as caught:
            decoder.feed(self.good_frame + second_good)
        self.assertEqual(caught.exception.category, 'receiver')
        self.assertIsInstance(caught.exception.__cause__, RuntimeError)
        # First delivered frame is not revoked.
        self.assertEqual(len(delivered), 2)
        self.assertEqual(object_tuple(delivered[0]), object_tuple(self.good_message))
        with self.assertRaisesRegex(FormatError, '^failed'):
            decoder.feed(self.good_frame)

        rebound = []
        decoder.reset(rebound.append)
        decoder.feed(self.good_frame)
        decoder.finish()
        self.assertEqual(len(rebound), 1)

    def test_bytewise_feed_delivers_each_frame_exactly_once(self):
        stream = self.good_frame + encode_safe(
            Message((Question((b'next',), 1),), (Record((), 1, (b'next',)),)))
        received = read_all(stream, SafeDecoder, chunk=1)
        self.assertEqual(len(received), 2)
        self.assertEqual([m.questions[0].name for m in received],
                         [(b'ok',), (b'next',)])


# ---------------------------------------------------------------------------
# Additive command-line surface
# ---------------------------------------------------------------------------

class CliSafeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        first, _ = fixture_messages()
        self.raw_path = self.directory / 'messages.raw'
        self.raw_path.write_bytes(encode(first, compressed=False))
        self.safe_path = self.directory / 'messages.snm'
        self.restored_path = self.directory / 'restored.raw'
        self.bad_path = self.directory / 'bad.snm'
        self.bad_path.write_bytes(indirect_dependency_frame()[0])
        self.env = dict(os.environ, PYTHONPATH=str(ROOT))

    def run_cli(self, *arguments):
        return subprocess.run(CLI + list(arguments), cwd=str(ROOT), env=self.env,
                              capture_output=True, timeout=60)

    def test_safe_encode_verify_decode_and_rejection(self):
        result = self.run_cli('encode', str(self.raw_path), '-o', str(self.safe_path), '--safe')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout.decode())
        self.assertEqual(report['frames'], 1)
        first, _ = fixture_messages()
        self.assertEqual(self.safe_path.read_bytes(), encode(first, safe=True))
        self.assertEqual(report['sha256'],
                         hashlib.sha256(encode(first, compressed=False)).hexdigest())

        verified = self.run_cli('verify', str(self.safe_path), '--safe')
        self.assertEqual(verified.returncode, 0, verified.stderr.decode())
        self.assertEqual(json.loads(verified.stdout.decode())['sha256'], report['sha256'])

        # The same standard frame verifies under the ordinary CLI too.
        plain_verify = self.run_cli('verify', str(self.safe_path))
        self.assertEqual(plain_verify.returncode, 0, plain_verify.stderr.decode())

        decoded = self.run_cli('decode', str(self.safe_path), '-o', str(self.restored_path), '--safe')
        self.assertEqual(decoded.returncode, 0, decoded.stderr.decode())
        self.assertEqual(self.restored_path.read_bytes(), encode(first, compressed=False))

        # The hostile indirect frame is accepted by the plain CLI verifier but
        # rejected by the safe verifier with the exact payload-pointer offset.
        plain_bad = self.run_cli('verify', str(self.bad_path))
        self.assertEqual(plain_bad.returncode, 0, plain_bad.stderr.decode())
        safe_bad = self.run_cli('verify', str(self.bad_path), '--safe')
        self.assertEqual(safe_bad.returncode, 1)
        self.assertEqual(safe_bad.stderr.decode(), 'dependency at 33\n')

        # Without the new flag the old CLI behavior is unchanged on the same
        # raw-to-compressed conversion.
        legacy_out = self.directory / 'legacy.snm'
        legacy = self.run_cli('encode', str(self.raw_path), '-o', str(legacy_out))
        self.assertEqual(legacy.returncode, 0, legacy.stderr.decode())
        self.assertEqual(legacy_out.read_bytes(), encode(first))


if __name__ == '__main__':
    unittest.main()

"""Regression tests for the optimized bounded conversion pipeline.

These cases pin the performance-preserving behaviour: direct canonical-wire
hashing for raw sources, stage read-back mismatch reporting, the 64 KiB read
boundary with a exactly-65535-byte frame, and the 4096-frame stream limit.
"""
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from oracle import GOLD, GOLD_OBJECT, RAW
from suffix_name_messages import Decoder, FormatError, Message, Question, Record, encode
from suffix_name_messages.files import run
import suffix_name_messages.files as files_mod


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


class OptimizationRegressionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_frame_observer_delivers_exact_assembled_frame(self):
        seen_raw, got = [], []
        decoder = Decoder(got.append, compressed=False, frame_observer=seen_raw.append)
        decoder.feed(RAW)
        decoder.finish()
        self.assertEqual(len(got), 1)
        self.assertEqual(object_tuple(got[0]), GOLD_OBJECT)
        self.assertEqual(b''.join(seen_raw), RAW)

        packed = encode(got[0])
        seen_packed, got2 = [], []
        decoder2 = Decoder(got2.append, compressed=True, frame_observer=seen_packed.append)
        decoder2.feed(packed)
        decoder2.finish()
        self.assertEqual(object_tuple(got2[0]), GOLD_OBJECT)
        self.assertEqual(b''.join(seen_packed), packed)

    def test_encode_receipt_sha_is_canonical_raw_sha(self):
        source = self.root / 'input.raw'
        target = self.root / 'output.snm'
        source.write_bytes(RAW)
        target.write_bytes(b'pre-existing-target')
        result = run('encode', source, target)
        self.assertEqual(result['frames'], 1)
        self.assertEqual(result['raw_bytes'], len(RAW))
        self.assertEqual(result['sha256'], sha256(RAW))
        self.assertEqual(target.read_bytes(), GOLD)

    def test_stage_verify_mismatch_is_reported_and_target_kept(self):
        source = self.root / 'input.raw'
        target = self.root / 'output'
        source.write_bytes(RAW)
        old_bytes = b'keep-the-old-target-byte-for-byte'
        target.write_bytes(old_bytes)

        other = encode(Message((Question((b'a-different-message',), 0),),))
        real_scan = files_mod._scan
        intercepted = {'readback': False}

        def swapping_scan(fd, compressed, output=None, **kwargs):
            if output is None and not intercepted['readback']:
                # The staged file still parses, but holds a different message:
                # the production read-back must reject it via stage_verify.
                intercepted['readback'] = True
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                view = memoryview(other)
                while view:
                    written = os.write(fd, view)
                    self.assertGreater(written, 0)
                    view = view[written:]
                os.lseek(fd, 0, os.SEEK_SET)
            return real_scan(fd, compressed, output, **kwargs)

        with patch.object(files_mod, '_scan', swapping_scan):
            with self.assertRaises(FormatError) as caught:
                run('encode', source, target)
        self.assertEqual(caught.exception.category, 'stage_verify')
        self.assertIsNone(caught.exception.__cause__)
        self.assertEqual(target.read_bytes(), old_bytes)
        self.assertTrue(intercepted['readback'])
        self.assertFalse(list(self.root.glob('*.stage')))

    def test_exactly_max_frame_supported_with_64k_read_cap(self):
        # 128 opaque records; contributions 5 + payload length each.
        # total frame = 17 + 128*5 + sum(payloads) = 65535.
        payload_lengths = [507] * 127 + [489]
        records = tuple(
            Record((), 7, bytes((index * 37 + offset) & 0xFF
                                for offset in range(length)))
            for index, length in enumerate(payload_lengths))
        raw = encode(Message((), records), compressed=False)
        self.assertEqual(len(raw), 65535)

        source = self.root / 'max.raw'
        packed = self.root / 'max.snm'
        restored = self.root / 'max.restored'
        source.write_bytes(raw)

        max_request = 0
        real_read = os.read

        def counting_read(fd, length):
            nonlocal max_request
            if length > max_request:
                max_request = length
            return real_read(fd, length)

        with patch.object(files_mod.os, 'read', counting_read):
            encoded_result = run('encode', source, packed)
        self.assertLessEqual(max_request, 65536)
        self.assertEqual(encoded_result['frames'], 1)
        self.assertEqual(encoded_result['raw_bytes'], 65535)

        decoded_result = run('decode', packed, restored)
        self.assertEqual(restored.read_bytes(), raw)
        self.assertEqual(decoded_result['sha256'], sha256(raw))

    def test_exactly_4096_frames_accepted_and_4097_rejected(self):
        empty_raw = encode(Message(), compressed=False)
        self.assertEqual(len(empty_raw), 17)
        empty_packed = encode(Message())
        self.assertEqual(len(empty_packed), 17)

        good = self.root / '4096.raw'
        target = self.root / '4096.snm'
        good.write_bytes(empty_raw * 4096)
        result = run('encode', good, target)
        self.assertEqual(result['frames'], 4096)
        self.assertEqual(target.read_bytes(), empty_packed * 4096)

        bad = self.root / '4097.raw'
        bad.write_bytes(empty_raw * 4097)
        with self.assertRaises(FormatError) as caught:
            run('encode', bad, self.root / '4097.snm')
        self.assertEqual(caught.exception.category, 'frame_limit')
        self.assertEqual(caught.exception.offset, 4096 * len(empty_raw))


if __name__ == '__main__':
    unittest.main()

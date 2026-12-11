"""Offline regression for sealed repair material and local frame recovery."""
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from oracle import GOLD, GOLD_BODY, GOLD_OBJECT, RAW, dump, frame, load, literal
from suffix_name_messages import (Decoder, FormatError, Message, Record, create_repair,
                                  restore_frames, encode)
from suffix_name_messages.files import run


SEED = 620513
FRAMES = 128
GROUPS = ('shared', 'opaque', 'chain')
LIMIT_REPAIR = 330_000
LIMIT_READ = 27_200
CLI = [sys.executable, '-B', '-m', 'suffix_name_messages']


def references(stream):
    """Return frame start offsets and exact wire bytes using an independent split."""
    starts, frames, cursor = [], [], 0
    while cursor < len(stream):
        length = int.from_bytes(stream[cursor + 5:cursor + 9], 'little')
        starts.append(cursor)
        frames.append(stream[cursor:cursor + length])
        cursor += length
    if sum(map(len, frames)) != len(stream) or cursor != len(stream):
        raise AssertionError('fixture is not a clean stream')
    return starts, frames


def acceptance_fixture(worker):
    """Produce the offline benchmark worker sample with the specified substitution."""
    rng = random.Random(SEED + worker)
    encoded = {name: [] for name in GROUPS}
    for index in range(FRAMES):
        suffix = (b'Sales', b'Directory', b'Local')
        owner = (b'node-00',) + suffix
        names = tuple(((f'node-{i:02}'.encode(),) + suffix, 2) for i in range(12))
        encoded['shared'].append(dump(names, ((owner, 1, suffix), (owner, 7, bytes([index])))))
        low = tuple(((rng.randbytes(19), rng.randbytes(27)), 42) for _ in range(8))
        payload = bytes(range(256)) + rng.randbytes(128)
        encoded['opaque'].append(dump(low, ((low[0][0], 65535, payload), ((), 0, b''))))
        name = (b'chain-' + rng.randbytes(9),)
        nested, initial = [], name
        for depth in range(10):
            name = (bytes([depth, index]),) + name
            nested.append(((), 1, name))
        encoded['chain'].append(dump(((initial, 1),), tuple(nested)))

    substitution = random.Random(SEED)
    frames = []
    for name in GROUPS:
        raw = b''.join(encoded[name])
        messages = []
        decoder = Decoder(messages.append, compressed=False)
        for start in range(0, len(raw), 65536):
            decoder.feed(raw[start:start + 65536])
        decoder.finish()
        for message in messages:
            if name == 'opaque':
                replacement = substitution.randbytes(4096)
                records = tuple(Record(item.owner, item.type,
                                       replacement if item.type == 65535 else item.payload)
                                for item in message.records)
                message = Message(message.questions, records)
            frames.append(encode(message))
    return b''.join(frames)


class RepairTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.archive = self.root / 'archive.snm'
        self.repair = self.root / 'archive.snp'
        self.damaged = self.root / 'damaged.snm'

    def publish(self, stream):
        self.archive.write_bytes(stream)
        return create_repair(self.archive, self.repair)

    def damage(self, stream, indices):
        starts, frames = references(stream)
        damaged = bytearray(stream)
        for index in indices:
            damaged[starts[index]:starts[index] + len(frames[index])] = bytes(len(frames[index]))
        self.damaged.write_bytes(damaged)
        return damaged

    def assert_restored(self, stream, indices, request=None):
        starts, frames = references(stream)
        results = restore_frames(self.repair, self.damaged, request if request is not None else indices)
        self.assertEqual(len(results), len(indices))
        for item, index in zip(results, request if request is not None else indices):
            self.assertEqual(item.offset, starts[index])
            self.assertEqual(item.frame, frames[index])
        return results

    def test_round_trip_all_pairs_with_independent_wire(self):
        stream = GOLD * 7
        self.assertEqual(self.archive.write_bytes(stream), len(stream))
        report = self.publish(stream)
        self.assertEqual(report['frames'], 7)
        self.assertEqual(self.archive.read_bytes(), stream)
        starts, frames = references(stream)
        for index in range(len(frames)):
            self.damage(stream, [index])
            self.assert_restored(stream, [index])
        for index in range(len(frames) - 1):
            self.damage(stream, [index, index + 1])
            self.assert_restored(stream, [index, index + 1])
            self.assert_restored(stream, [index, index + 1], [index + 1, index])

    def test_noncanonical_wire_and_crc_correct_bad_reference(self):
        # A legal but non-canonical frame: the second name repeats a literal
        # even though a backwards pointer would save space.
        noncanonical = frame(literal((b'Lab',)) + b'\0\0' + b'\x80\x0d\x00' + b'\0\0', 2)
        self.assertEqual(len(noncanonical), 29)
        message, = self._decode(noncanonical)
        self.assertEqual([item.name for item in message.questions], [(b'Lab',), (b'Lab',)])

        # A CRC-correct frame with an illegal backwards reference is still
        # invalid: its CRC only covers bytes, not meaning.
        illegal = frame(b'\x80\x0d\x00' + b'\0\0', 1)
        with self.assertRaises(FormatError) as caught:
            self._decode(illegal)
        self.assertEqual((caught.exception.category, caught.exception.offset), ('pointer', 13))

        stream = frame(GOLD_BODY, 2, 1) + noncanonical + GOLD
        self.publish(stream)
        self.assertEqual(self.archive.read_bytes(), stream)
        self.damage(stream, [1])
        self.assert_restored(stream, [1])

        bad_stream = frame(GOLD_BODY, 2, 1) + illegal
        self.archive.write_bytes(bad_stream)
        target = self.root / 'bad-ref.snp'
        with self.assertRaises(FormatError) as caught:
            create_repair(self.archive, target)
        self.assertEqual((caught.exception.category, caught.exception.offset),
                         ('pointer', len(frame(GOLD_BODY, 2, 1)) + 13))
        self.assertFalse(target.exists())

    def _decode(self, data):
        messages = []
        decoder = Decoder(messages.append)
        decoder.feed(data)
        decoder.finish()
        return messages

    def test_illegal_source_rejected_with_existing_category_and_offset(self):
        target = self.root / 'bad.snp'
        cases = []
        broken = bytearray(GOLD)
        broken[20] ^= 1
        cases.append((bytes(broken), 'crc', len(GOLD) - 4))
        cases.append((GOLD + GOLD[:-1], 'truncated', 2 * len(GOLD) - 1))
        cases.append((GOLD[:-1], 'truncated', len(GOLD) - 1))
        cases.append((b'BAD!' + GOLD[4:], 'magic', 0))
        for stream, category, offset in cases:
            self.archive.write_bytes(stream)
            for reset in (False, True):
                if target.exists():
                    target.unlink()
                with self.assertRaises(FormatError) as caught:
                    create_repair(self.archive, target)
                self.assertEqual((caught.exception.category, caught.exception.offset), (category, offset))
                self.assertFalse(target.exists())
        empty = self.root / 'empty'
        empty.write_bytes(b'')
        with self.assertRaises(FormatError) as caught:
            create_repair(empty, target)
        self.assertEqual((caught.exception.category, caught.exception.offset), ('empty', 0))

    def test_repair_is_independent_of_creating_process(self):
        stream = GOLD * 4
        self.publish(stream)
        self.damage(stream, [1, 2])
        script = (
            'import json,sys\n'
            'from suffix_name_messages import restore_frames\n'
            'items=restore_frames(sys.argv[1], sys.argv[2], [2,1])\n'
            'print(json.dumps([(i.offset, i.frame.hex()) for i in items]))\n'
        )
        result = subprocess.run([sys.executable, '-B', '-c', script, str(self.repair), str(self.damaged)],
                                capture_output=True, text=True, timeout=20,
                                env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.assertEqual(result.returncode, 0, result.stderr)
        starts, frames = references(stream)
        self.assertEqual(json.loads(result.stdout), [[starts[2], frames[2].hex()], [starts[1], frames[1].hex()]])

    def test_rejections_are_all_or_nothing(self):
        stream = GOLD * 6
        self.publish(stream)
        starts, frames = references(stream)
        self.damage(stream, [2, 3])
        self.assert_restored(stream, [2, 3])
        for request in ([0, 2], [2, 2], [-1], [6], [0, 1, 2], [], 2):
            with self.assertRaises(FormatError) as caught:
                restore_frames(self.repair, self.damaged, request)
            self.assertIn(caught.exception.category, ('repair_index',), request)

        original = self.repair.read_bytes()
        for size in (0, 1, len(original) // 2, len(original) - 1):
            self.repair.write_bytes(original[:size])
            with self.assertRaises(FormatError) as caught:
                restore_frames(self.repair, self.damaged, [2])
            self.assertEqual(caught.exception.category, 'repair_material')
        for position in (0, 5, 20, len(original) - 1):
            corrupt = bytearray(original)
            corrupt[position] ^= 0x80
            self.repair.write_bytes(corrupt)
            with self.assertRaises(FormatError) as caught:
                restore_frames(self.repair, self.damaged, [2])
            self.assertEqual(caught.exception.category, 'repair_material')
        self.repair.write_bytes(original)

        bad_size = bytearray(stream)
        bad_size[2:4] = b'\x00\x40'
        self.damaged.write_bytes(bad_size)
        with self.assertRaises(FormatError) as caught:
            restore_frames(self.repair, self.damaged, [2])
        self.assertIn(caught.exception.category, ('archive_size', 'source_mismatch'))
        self.damaged.write_bytes(stream[:-1])
        with self.assertRaises(FormatError) as caught:
            restore_frames(self.repair, self.damaged, [2])
        self.assertEqual(caught.exception.category, 'archive_size')

    def test_surviving_frame_substitution_detected_then_retry(self):
        stream = GOLD * 6
        self.publish(stream)
        starts, frames = references(stream)
        # Replace surviving frame 4 with a different legal frame of equal length.
        other = self._legal_same_length(frames[4])
        self.assertNotEqual(other, frames[4])
        self.assertEqual(len(other), len(frames[4]))
        self._decode(other)  # it is a legal v1 frame with a correct CRC
        damaged = bytearray(stream)
        damaged[starts[2]:starts[2] + len(frames[2])] = bytes(len(frames[2]))
        damaged[starts[3]:starts[3] + len(frames[3])] = bytes(len(frames[3]))
        damaged[starts[4]:starts[4] + len(frames[4])] = other
        self.damaged.write_bytes(damaged)
        with self.assertRaises(FormatError) as caught:
            restore_frames(self.repair, self.damaged, [2, 3])
        self.assertEqual(caught.exception.category, 'source_mismatch')
        self.assertEqual(caught.exception.offset, starts[4])
        # Same repair material and a correct archive now succeeds.
        self.damage(stream, [2, 3])
        self.assert_restored(stream, [2, 3])

    def test_single_request_ignores_damage_outside_its_row(self):
        stream = GOLD * 6
        self.publish(stream)
        starts, frames = references(stream)
        # The fault covers frames 3 and 4; only frame 4 is requested.
        self.damage(stream, [3, 4])
        self.assert_restored(stream, [4])
        self.damage(stream, [1, 2])
        self.assert_restored(stream, [1])

    def test_adjacent_pair_feeding_another_legal_frame_detected(self):
        stream = GOLD * 6
        self.publish(stream)
        starts, frames = references(stream)
        damaged = bytearray(stream)
        for index in (1, 2):
            damaged[starts[index]:starts[index] + len(frames[index])] = bytes(len(frames[index]))
        # Frame 0 survives but is swapped for a legal frame with the same CRC.
        replaced = self._legal_same_length(frames[0])
        self.assertNotEqual(replaced, frames[0])
        self.assertEqual(len(replaced), len(frames[0]))
        damaged[starts[0]:starts[0] + len(frames[0])] = replaced
        self.damaged.write_bytes(damaged)
        with self.assertRaises(FormatError) as caught:
            restore_frames(self.repair, self.damaged, [1, 2])
        self.assertEqual(caught.exception.category, 'source_mismatch')
        self.damage(stream, [1, 2])
        self.assert_restored(stream, [1, 2])

    def _legal_same_length(self, wire):
        # Change the question type (legal, CRC repaired) keeping the length.
        body = bytearray(wire)
        body[19] ^= 1
        body[-4:] = b'\0\0\0\0'
        body[-4:] = __import__('zlib').crc32(bytes(body[:-4])).to_bytes(4, 'little')
        return bytes(body)

    def test_restore_does_not_modify_source_and_cli_write_back(self):
        stream = GOLD * 4
        self.publish(stream)
        self.damage(stream, [1, 2])
        before = self.damaged.read_bytes()
        restore_frames(self.repair, self.damaged, [1, 2])
        self.assertEqual(self.damaged.read_bytes(), before)

        output = self.root / 'replacements.json'
        result = subprocess.run(CLI + ['restore', str(self.repair), str(self.damaged),
                                       '-i', '2', '-i', '1', '-o', str(output)],
                                capture_output=True, timeout=20,
                                env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.assertEqual(result.returncode, 0, result.stderr)
        items = json.loads(output.read_text())
        self.assertEqual([item['offset'] for item in items], [len(GOLD) * 2, len(GOLD)])
        written = bytearray(before)
        for item in items:
            written[item['offset']:item['offset'] + len(GOLD)] = bytes.fromhex(item['frame'])
        self.assertEqual(bytes(written), stream)

        # Existing verify and decode accept the rewritten archive and agree.
        rewritten = self.root / 'rewritten.snm'
        rewritten.write_bytes(written)
        verified = subprocess.run(CLI + ['verify', str(rewritten)], capture_output=True, timeout=20,
                                  env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)['sha256'], hashlib.sha256(RAW * 4).hexdigest())
        restored = self.root / 'restored.raw'
        run('decode', rewritten, restored)
        self.assertEqual(restored.read_bytes(), RAW * 4)
        self.assertEqual(load(restored.read_bytes()), [GOLD_OBJECT] * 4)

    def test_creating_with_a_changing_archive_publishes_nothing(self):
        stream = GOLD * 4
        self.archive.write_bytes(stream)
        target = self.root / 'changing.snp'
        real = __import__('suffix_name_messages.repair', fromlist=['_pread_exact'])._pread_exact
        state = {'wrote': False}

        def mutate_source(fd, offset, size):
            if not state['wrote']:
                state['wrote'] = True
                with open(self.archive, 'r+b') as handle:
                    handle.seek(0)
                    handle.write(b'X')
                os.utime(self.archive, ns=(123456789, 123456789))
            return real(fd, offset, size)

        with patch('suffix_name_messages.repair._pread_exact', mutate_source):
            with self.assertRaises(FormatError) as caught:
                create_repair(self.archive, target)
        self.assertIn(caught.exception.category, ('input_changed', 'crc'))
        self.assertFalse(target.exists())
        self.assertFalse(list(self.root.glob('.snm-repair-*')))

    def test_cli_repair_command(self):
        stream = GOLD * 3
        self.archive.write_bytes(stream)
        result = subprocess.run(CLI + ['repair', str(self.archive), '-o', str(self.repair)],
                                capture_output=True, timeout=20,
                                env=dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1])))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['frames'], 3)
        self.assertEqual(report['repair_bytes'], self.repair.stat().st_size)


class AcceptanceTests(unittest.TestCase):
    """Capacity and localized-read acceptance on the offline benchmark sample."""

    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        cls.stream = acceptance_fixture(0)
        cls.starts, cls.frames = references(cls.stream)
        cls.archive = cls.root / 'archive.snm'
        cls.repair = cls.root / 'archive.snp'
        cls.archive.write_bytes(cls.stream)
        cls.report = create_repair(cls.archive, cls.repair)

    def test_fixture_shape(self):
        self.assertEqual(len(self.stream), 627_072)
        self.assertEqual(len(self.frames), 384)
        self.assertEqual(sum(len(f) for f in self.frames), len(self.stream))

    def test_material_capacity(self):
        self.assertLessEqual(self.report['repair_bytes'], LIMIT_REPAIR)
        self.assertEqual(self.report['repair_bytes'], self.repair.stat().st_size)

    def test_every_adjacent_pair_restores_within_read_budget(self):
        damaged = self.root / 'damaged.snm'
        real = os.pread
        worst = 0
        for index in range(len(self.frames) - 1):
            first, second = self.frames[index], self.frames[index + 1]
            data = bytearray(self.stream)
            data[self.starts[index]:self.starts[index] + len(first)] = bytes(len(first))
            data[self.starts[index + 1]:self.starts[index + 1] + len(second)] = bytes(len(second))
            damaged.write_bytes(data)
            counter = [0]

            def counted(fd, size, offset):
                chunk = real(fd, size, offset)
                counter[0] += len(chunk)
                return chunk

            with patch('os.pread', counted):
                results = restore_frames(self.repair, damaged, [index + 1, index])
            self.assertEqual([item.frame for item in results], [second, first])
            self.assertEqual([item.offset for item in results],
                             [self.starts[index + 1], self.starts[index]])
            worst = max(worst, counter[0])
        self.assertLessEqual(worst, LIMIT_READ)

    def test_single_frame_restores_within_read_budget(self):
        damaged = self.root / 'damaged-single.snm'
        real = os.pread
        worst = 0
        for index, wire in enumerate(self.frames):
            data = bytearray(self.stream)
            data[self.starts[index]:self.starts[index] + len(wire)] = bytes(len(wire))
            damaged.write_bytes(data)
            counter = [0]

            def counted(fd, size, offset):
                chunk = real(fd, size, offset)
                counter[0] += len(chunk)
                return chunk

            with patch('os.pread', counted):
                result, = restore_frames(self.repair, damaged, [index])
            self.assertEqual(result.frame, wire)
            worst = max(worst, counter[0])
        self.assertLessEqual(worst, LIMIT_READ)


if __name__ == '__main__':
    unittest.main()

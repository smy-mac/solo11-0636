"""Regression tests for the bounded batch delivery command."""
import itertools
import json
import os
from pathlib import Path
import random
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from oracle import GOLD, load as oracle_load
from suffix_name_messages import (Decoder, FormatError, Message, Question,
                                  Record, encode, plan_frames, plan_segments)
from suffix_name_messages.files import run

ROOT = Path(__file__).resolve().parents[1]
CLI = [sys.executable or shutil.which('python3') or '/usr/bin/python3',
       '-B', '-m', 'suffix_name_messages']


def cli_env():
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    return env


def read_messages(data, compressed=True):
    messages = []
    decoder = Decoder(messages.append, compressed=compressed)
    decoder.feed(data)
    decoder.finish()
    return messages


def flat_entries(messages):
    entries = []
    for message in messages:
        for question in message.questions:
            entries.append(('q', question.name, question.type))
        for record in message.records:
            entries.append(('r', record.owner, record.type, record.payload))
    return entries


def wire_frames(data):
    frames = []
    offset = 0
    while offset < len(data):
        length = struct.unpack_from('<I', data, offset + 5)[0]
        frames.append(data[offset:offset + length])
        offset += length
    assert offset == len(data)
    return frames


def four_questions():
    a = b'a' * 10
    b = b'b' * 10
    return Message((Question((a,), 2), Question((b,), 2),
                    Question((b,), 2), Question((b,), 2)))


def brute_min_partition(message, limit):
    """Independent exhaustive minimum-frame partition reference."""
    entries = flat_entries_list(message)
    n = len(entries)
    if n == 0:
        return 1

    def segment_bytes(start, end):
        qs = tuple(e[1] for e in entries[start:end] if e[0] == 'q')
        rs = tuple(e[1] for e in entries[start:end] if e[0] == 'r')
        return len(encode(Message(qs, rs)))

    best = n + 1
    for cuts in itertools.product((0, 1), repeat=n - 1):
        bounds = [0]
        for index, cut in enumerate(cuts, start=1):
            if cut:
                bounds.append(index)
        bounds.append(n)
        pieces = list(zip(bounds, bounds[1:]))
        if all(segment_bytes(s, e) <= limit for s, e in pieces):
            best = min(best, len(pieces))
    return None if best == n + 1 else best


def flat_entries_list(message):
    entries = []
    for question in message.questions:
        entries.append(('q', question))
    for record in message.records:
        entries.append(('r', record))
    return entries


class PlannerTests(unittest.TestCase):
    def test_spec_example_45_bytes_two_frames(self):
        message = four_questions()
        frames = plan_frames(message, 45)
        self.assertIsNotNone(frames)
        self.assertEqual(len(frames), 2)
        self.assertTrue(all(len(frame) <= 45 for frame in frames))
        # Our deterministic fullest-prefix tie-break takes Q0+Q1 in the
        # first frame (exactly 45 bytes) and Q2+Q3 in the second (36).
        self.assertEqual([len(frame) for frame in frames], [45, 36])
        decoded = read_messages(b''.join(frames))
        self.assertEqual(flat_entries(decoded), flat_entries([message]))
        for frame in frames:  # every frame is independently readable
            self.assertEqual(len(read_messages(frame)), 1)
        # The other minimum partition ([Q0] | [Q1,Q2,Q3]) is also legal and
        # must satisfy the same acceptance invariants.
        alternative = [encode(Message((message.questions[0],), ())),
                       encode(Message(message.questions[1:], ()))]
        self.assertEqual([len(frame) for frame in alternative], [31, 41])
        self.assertTrue(all(len(frame) <= 45 for frame in alternative))
        self.assertEqual(flat_entries(read_messages(b''.join(alternative))),
                         flat_entries([message]))

    def test_empty_source_message_one_empty_frame(self):
        frames = plan_frames(Message(), 17)
        self.assertEqual(frames, [encode(Message())])
        self.assertEqual(len(frames[0]), 17)
        decoded = read_messages(frames[0])
        self.assertEqual(decoded, [Message()])
        self.assertEqual(plan_frames(Message(), 65535), frames)

    def test_deterministic_and_chunk_independent_planning(self):
        rng = random.Random(620513)
        messages = []
        for _ in range(20):
            questions = tuple(Question(
                tuple(rng.randbytes(rng.randint(1, 6)) for _ in range(rng.randint(0, 3))),
                rng.randrange(65536)) for _ in range(rng.randint(0, 8)))
            records = []
            for _ in range(rng.randint(0, 6)):
                owner = tuple(rng.randbytes(rng.randint(1, 8)) for _ in range(rng.randint(0, 3)))
                kind = rng.choice((0, 1, 2, 7, 65535))
                payload = (tuple(rng.randbytes(rng.randint(1, 5)) for _ in range(rng.randint(0, 2)))
                           if kind == 1 else rng.randbytes(rng.randint(0, 200)))
                records.append(Record(owner, kind, payload))
            messages.append(Message(questions, tuple(records)))
        for message in messages:
            for limit in (17, 20, 30, 45, 100, 512, 65535):
                first = plan_frames(message, limit)
                second = plan_frames(message, limit)
                self.assertEqual(first, second)
                if first is not None:
                    self.assertTrue(all(len(frame) <= limit for frame in first))
                    self.assertEqual(flat_entries(read_messages(b''.join(first))),
                                     flat_entries([message]))

    def test_minimum_frame_count_matches_exhaustive_reference(self):
        rng = random.Random(424242)
        for case in range(40):
            nq = rng.randint(0, 5)
            nr = rng.randint(0, 4)
            questions = tuple(Question((bytes([rng.randrange(256)]) * rng.randint(1, 4),),
                                       rng.randrange(8)) for _ in range(nq))
            records = []
            for _ in range(nr):
                owner = (b'own', bytes([rng.randrange(256)]))
                kind = rng.choice((0, 1, 2))
                if kind == 1:
                    payload = (b'pay',)
                else:
                    payload = rng.randbytes(rng.randint(0, 40))
                records.append(Record(owner, kind, payload))
            message = Message(questions, tuple(records))
            for limit in (17, 25, 40, 64, 128):
                planned = plan_frames(message, limit)
                reference = brute_min_partition(message, limit)
                if reference is None:
                    self.assertIsNone(planned, f'case {case} limit {limit}')
                else:
                    self.assertIsNotNone(planned)
                    self.assertEqual(len(planned), reference,
                                     f'case {case} limit {limit}: '
                                     f'planner {len(planned)} vs exhaustive {reference}')
                    self.assertTrue(all(len(f) <= limit for f in planned))

    def test_unplannable_atomic_item_reports_none(self):
        big_record = Record((), 2, b'x' * 1000)
        message = Message((), (big_record,))
        self.assertIsNone(plan_frames(message, 512))
        planned = plan_segments(message, 2048)
        self.assertEqual(len(planned), 1)
        self.assertEqual(planned[0][1], encode(message))

    def test_whole_fit_is_single_canonical_frame(self):
        message = four_questions()
        frames = plan_frames(message, 65535)
        self.assertEqual(frames, [encode(message)])
        self.assertEqual(len(frames[0]), len(encode(message)))

    def test_invalid_limit_rejected(self):
        for bad in (16, 65536, -1, '512', True, None):
            with self.assertRaises(ValueError):
                plan_frames(Message(), bad)


class BatchCliTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def run_cli(self, *arguments, input_bytes=None):
        return subprocess.run(CLI + list(arguments), cwd=str(ROOT), env=cli_env(),
                              input=input_bytes, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=60)

    def test_example4_cli_alias_and_json(self):
        source = self.root / 'four.snm'
        target = self.root / 'four.out'
        source.write_bytes(encode(four_questions()))
        result = self.run_cli('split', str(source), '-o', str(target), '--limit', '45')
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['frames'], 2)
        self.assertEqual(report['limit'], 45)
        frames = wire_frames(target.read_bytes())
        self.assertEqual([len(frame) for frame in frames], [45, 36])
        self.assertEqual(flat_entries(read_messages(target.read_bytes())),
                         flat_entries([four_questions()]))
        verified = self.run_cli('verify', str(target))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertEqual(json.loads(verified.stdout)['frames'], 2)

    def test_readme_scale_2048_and_2049(self):
        x2048 = self.root / 'readme2048.snm'
        x2049 = self.root / 'readme2049.snm'
        x2048.write_bytes(GOLD * 2048)
        x2049.write_bytes(GOLD * 2049)

        out38 = self.root / 'r2048-38.out'
        ok = self.run_cli('batch', str(x2048), '-o', str(out38), '--frame-limit', '38')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(len(wire_frames(out38.read_bytes())), 4096)
        self.assertTrue(all(len(f) <= 38 for f in wire_frames(out38.read_bytes())))

        rejected = self.run_cli('batch', str(x2049), '-o', str(self.root / 'r2049-38.out'),
                                '--frame-limit', '38')
        self.assertEqual(rejected.returncode, 1)
        self.assertEqual(rejected.stderr, b'frame_limit at 88064\n')

        out43 = self.root / 'r2049-43.out'
        ok43 = self.run_cli('batch', str(x2049), '-o', str(out43), '--frame-limit', '43')
        self.assertEqual(ok43.returncode, 0, ok43.stderr)
        output = out43.read_bytes()
        self.assertEqual(len(wire_frames(output)), 2049)
        self.assertEqual(output, GOLD * 2049)

    def test_argument_limit_usage_errors(self):
        source = self.root / 'x.snm'
        source.write_bytes(GOLD)
        for bad in ('16', '65536', 'abc'):
            result = self.run_cli('batch', str(source), '-o', str(self.root / 'o'),
                                  '--frame-limit', bad)
            self.assertEqual(result.returncode, 2, (bad, result.stdout, result.stderr))
        result = self.run_cli('batch', str(source), '-o', str(self.root / 'o'))
        self.assertEqual(result.returncode, 2)  # required option

    def test_stdin_short_read_chunks_match_file_output(self):
        source = self.root / 'four.snm'
        source.write_bytes(encode(four_questions()))
        file_target = self.root / 'file.out'
        ok = self.run_cli('batch', str(source), '-o', str(file_target), '--frame-limit', '45')
        self.assertEqual(ok.returncode, 0, ok.stderr)
        data = source.read_bytes()
        for step in (1, 3, 17):
            chunks = b''.join(data[i:i + step] for i in range(0, len(data), step))
            result = self.run_cli('batch', '-', '-o', str(self.root / f'stdin-{step}.out'),
                                  '--frame-limit', '45', input_bytes=chunks)
            self.assertEqual(result.returncode, 0, (step, result.stderr))
            self.assertEqual((self.root / f'stdin-{step}.out').read_bytes(),
                             file_target.read_bytes())

    def test_delivered_offline_acceptance_tool(self):
        tool = ROOT / 'tools' / 'verify_batch.py'
        work = self.root / 'accept-work'
        result = subprocess.run(
            [sys.executable, '-B', str(tool), '--work-dir', str(work)],
            cwd=str(ROOT), env=cli_env(), stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=240)
        self.assertEqual(result.returncode, 0, result.stderr.decode()[-4000:])
        report = json.loads(result.stdout.decode().strip().splitlines()[-1])
        self.assertTrue(report['passed'])
        self.assertEqual(report['seed_groups']['shared']['output_frames'], 128)
        self.assertEqual(report['seed_groups']['opaque']['output_frames'], 256)
        self.assertEqual(report['seed_groups']['chain']['output_frames'], 128)
        self.assertEqual(report['frozen_source_max_frame_bytes']['opaque'], 821)
        self.assertLessEqual(report['overall_max_output_frame_bytes'], 512)


class BatchPublicationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'source.snm'
        self.target = self.root / 'target.out'
        self.source.write_bytes(encode(four_questions()))
        self.old_bytes = b'existing target\x00\xff' * 4
        self.target.write_bytes(self.old_bytes)

    def test_packet_limit_preserves_target_and_rerun_publishes(self):
        big = encode(Message((), (Record((), 2, b'x' * 1000),)))
        bad_source = self.root / 'bad-offset.snm'
        bad_source.write_bytes(GOLD + big)  # second source frame starts at 43
        with self.assertRaisesRegex(FormatError, r'^packet_limit at 43$'):
            run('batch', bad_source, self.target, frame_limit=512)
        self.assertEqual(self.target.read_bytes(), self.old_bytes)
        self.assertFalse(list(self.root.glob('.snm-v1-*.stage')))
        self.assertEqual(len(list(self.root.glob('.snm-v1-*.lock'))), 1)

        result = run('batch', bad_source, self.target, frame_limit=2048)
        self.assertEqual(result['frames'], 2)
        output = self.target.read_bytes()
        self.assertTrue(all(len(frame) <= 2048 for frame in wire_frames(output)))
        messages = read_messages(output)
        expected_gold = flat_entries(read_messages(GOLD))
        self.assertEqual(flat_entries(messages),
                         expected_gold + [('r', (), 2, b'x' * 1000)])
        verified = subprocess.run(CLI + ['verify', str(self.target)], cwd=str(ROOT),
                                  env=cli_env(), capture_output=True, timeout=30)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_bad_tail_preserves_and_corrected_rerun(self):
        bad = self.root / 'tail.snm'
        bad.write_bytes(GOLD + b'x')
        with self.assertRaisesRegex(FormatError, r'^truncated at 44$'):
            run('batch', bad, self.target, frame_limit=38)
        self.assertEqual(self.target.read_bytes(), self.old_bytes)
        self.assertFalse(list(self.root.glob('.snm-v1-*.stage')))
        good = self.root / 'good.snm'
        good.write_bytes(GOLD)
        result = run('batch', good, self.target, frame_limit=38)
        self.assertEqual(result['frames'], 2)
        self.assertEqual(flat_entries(read_messages(self.target.read_bytes())),
                         flat_entries(read_messages(GOLD)))

    def test_write_failure_preserves_target(self):
        real_write = os.write

        def failing_write(fd, data):
            if data:
                real_write(fd, data[:1])
            raise OSError('injected write failure')

        with patch('suffix_name_messages.batch.write_all', failing_write):
            with self.assertRaisesRegex(FormatError, r'^output_io at 0$'):
                run('batch', self.source, self.target, frame_limit=45)
        self.assertEqual(self.target.read_bytes(), self.old_bytes)
        self.assertFalse(list(self.root.glob('.snm-v1-*.stage')))

    def test_same_file_input_output_rejected(self):
        same = self.root / 'same.snm'
        same.write_bytes(encode(four_questions()))
        with self.assertRaisesRegex(FormatError, r'^same_file at 0$'):
            run('batch', same, same, frame_limit=45)
        self.assertEqual(same.read_bytes(), encode(four_questions()))

    def test_directory_sync_failure_is_uncertain_then_rerun_ok(self):
        real_sync = os.fsync
        calls = []

        def sync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError('directory sync failure')
            real_sync(fd)

        with patch('suffix_name_messages.files.os.fsync', sync):
            with self.assertRaisesRegex(
                    FormatError, rf'^publication_uncertain at {self.source.stat().st_size}$'):
                run('batch', self.source, self.target, frame_limit=45)
        # Replace already happened; the target is the complete batch output.
        self.assertEqual(len(wire_frames(self.target.read_bytes())), 2)
        self.assertEqual(flat_entries(read_messages(self.target.read_bytes())),
                         flat_entries([four_questions()]))
        # A stable rerun publishes cleanly through the same target.
        result = run('batch', self.source, self.target, frame_limit=45)
        self.assertEqual(result['frames'], 2)
        self.assertEqual(flat_entries(read_messages(self.target.read_bytes())),
                         flat_entries([four_questions()]))

    def test_kill_before_replace_preserves_and_recovers(self):
        command = CLI + ['batch', str(self.source), '-o', str(self.target),
                         '--frame-limit', '45']
        # Pipe 1: child writes R on the inherited write end; parent reads it.
        ready_r, notify_w = os.pipe()
        # Pipe 2: parent would write G to release the barrier; the test kills
        # the child while it waits instead.
        release_r, release_w = os.pipe()
        env = dict(cli_env(), SNM_TEST_BEFORE_REPLACE=f'{notify_w},{release_r}')
        stage = None
        try:
            with subprocess.Popen(command, env=env,
                                   pass_fds=(notify_w, release_r),
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    self.assertTrue(select.select([ready_r], [], [], 10)[0])
                    self.assertEqual(os.read(ready_r, 1), b'R')
                    stages = list(self.root.glob('.snm-v1-*.stage'))
                    self.assertEqual(len(stages), 1)
                    stage = stages[0]
                    stage_frames = wire_frames(stage.read_bytes())
                    self.assertEqual(len(stage_frames), 2)
                    self.assertEqual(flat_entries(read_messages(stage.read_bytes())),
                                     flat_entries([four_questions()]))
                    self.assertEqual(self.target.read_bytes(), self.old_bytes)
                    competitor = subprocess.run(command, cwd=str(ROOT), env=cli_env(),
                                                capture_output=True, timeout=10)
                    self.assertEqual(competitor.returncode, 1)
                    self.assertEqual(competitor.stderr, b'busy at 0\n')
                    os.kill(child.pid, signal.SIGKILL)
                    stdout, stderr = child.communicate(timeout=10)
                    self.assertEqual(child.returncode, -signal.SIGKILL)
                    self.assertEqual((stdout, stderr), (b'', b''))
                finally:
                    if child.poll() is None:
                        child.kill()
        finally:
            for fd in (ready_r, notify_w, release_r, release_w):
                os.close(fd)
        self.assertEqual(self.target.read_bytes(), self.old_bytes)
        self.assertTrue(stage.exists())
        recovered = subprocess.run(command, cwd=str(ROOT), env=cli_env(),
                                   capture_output=True, timeout=15)
        self.assertEqual(recovered.returncode, 0, recovered.stderr)
        self.assertEqual(flat_entries(read_messages(self.target.read_bytes())),
                         flat_entries([four_questions()]))
        self.assertFalse(list(self.root.glob('.snm-v1-*.stage')))
        verified = subprocess.run(CLI + ['verify', str(self.target)], cwd=str(ROOT),
                                  env=cli_env(), capture_output=True, timeout=15)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_literal_only_snm1_noncanonical_source(self):
        # Legal SNM1 magic carrying purely literal names where the canonical
        # encoder would emit backwards pointers for the repeated b-label.
        from oracle import frame, literal, little
        message = four_questions()
        body = b''.join(literal(question.name) + little(question.type)
                        for question in message.questions)
        noncanonical = frame(body, len(message.questions), 0, magic=b'SNM1')
        source = self.root / 'literal-snm1.snm'
        source.write_bytes(noncanonical)
        result = run('batch', source, self.target, frame_limit=45)
        self.assertEqual(result['frames'], 2)
        output = self.target.read_bytes()
        self.assertEqual([len(f) for f in wire_frames(output)], [45, 36])
        self.assertEqual(flat_entries(read_messages(output)), flat_entries([message]))
        # The independent oracle reads the CLI-decoded raw output.
        decoded = self.root / 'batch.raw'
        done = subprocess.run(CLI + ['decode', str(self.target), '-o', str(decoded)],
                              cwd=str(ROOT), env=cli_env(), capture_output=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)
        oracle_entries = []
        for questions, records in oracle_load(decoded.read_bytes()):
            oracle_entries += [('q', n, k) for n, k in questions]
            oracle_entries += [('r', o, t, p) for o, t, p in records]
        self.assertEqual(oracle_entries, flat_entries([message]))


if __name__ == '__main__':
    unittest.main()

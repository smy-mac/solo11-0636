"""Measured regression for early rejection of the fixed 61,535-byte sample.

One Python worker process and one receiver per round, one warm-up round and
three measured rounds, each round in a brand new process.  The fixture is
prepared outside the metering.  The measurement is the largest number of bytes
the source actually returned for the malformed sample across the three measured
rounds; the requirement is at most 256 bytes.
"""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from receipt_sample_worker import SAMPLE_SIZE, expected_object, object_tuple, samples, write_samples

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable or shutil.which('python3') or '/proc/self/exe'
WORKER = ROOT / 'tests' / 'receipt_sample_worker.py'
LIMIT = 256


def run_worker(directory):
    result = subprocess.run([PYTHON, '-B', str(WORKER), str(directory)],
                            capture_output=True, timeout=60, cwd=ROOT)
    if result.returncode != 0:
        raise AssertionError(f'worker failed: {result.stderr.decode("utf-8", "replace")}')
    return json.loads(result.stdout.decode('utf-8').strip().splitlines()[-1])


def environment_limits():
    limits = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            limits[name] = Path('/sys/fs/cgroup', name).read_text().strip()
        except OSError:
            limits[name] = 'unknown'
    return limits


class ReceiptBudgetTests(unittest.TestCase):
    def test_fixed_sample_early_rejection(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name) / 'samples'
        good, bad = write_samples(directory)
        self.assertEqual(len(good), SAMPLE_SIZE)
        self.assertEqual(len(bad), SAMPLE_SIZE)
        # The two samples differ only at byte 13 (the CRC necessarily follows
        # the changed content).
        self.assertEqual(good[:13], bad[:13])
        self.assertEqual(good[14:-4], bad[14:-4])
        self.assertEqual(bad[13], 0x40)

        rounds = [run_worker(directory) for _ in range(4)]
        warmup, measured = rounds[0], rounds[1:]
        for entry in rounds:
            self.assertTrue(entry['good_delivered'])
            self.assertFalse(entry['bad_cancelled'] and entry['bad_delivered'])
            self.assertEqual(entry['bad_category'], 'name_token')
            self.assertEqual(entry['bad_offset'], 13)
            self.assertEqual(entry['bad_delivered'], 0)
            self.assertTrue(entry['bad_cancelled'])
            self.assertEqual(entry['good_bytes'], SAMPLE_SIZE)
            self.assertLessEqual(entry['bad_bytes'], LIMIT)

        worst = max(entry['bad_bytes'] for entry in measured)
        self.assertLessEqual(worst, LIMIT)
        print(json.dumps(dict(limits=environment_limits(), warmup=warmup,
                              measured=measured, worst_bad_bytes=worst), sort_keys=True), flush=True)

    def test_expected_object_matches_oracle(self):
        # The worker's independent expectation must agree with the repo oracle.
        from oracle import dump, load
        questions, records = expected_object()
        raw = dump(questions, records)
        self.assertEqual(len(raw), SAMPLE_SIZE)
        self.assertEqual(load(raw), [expected_object()])


if __name__ == '__main__':
    unittest.main()

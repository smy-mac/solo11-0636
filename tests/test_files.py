import hashlib
import json
import os
from pathlib import Path
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from oracle import GOLD, GOLD_OBJECT, RAW, load
from suffix_name_messages import FormatError
from suffix_name_messages.files import run


CLI = [sys.executable or shutil.which("python3") or os.path.realpath("/proc/self/exe"), '-B', '-m', 'suffix_name_messages']


class FileTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / 'input'
        self.target = self.root / 'output'
        self.target.write_bytes(b'existing target\x00\xff')

    def test_real_short_stdin_and_short_writes(self):
        command = CLI + ['encode', '-', '-o', str(self.target)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                for offset in range(0, len(RAW), 3):
                    child.stdin.write(RAW[offset:offset + 3])
                    child.stdin.flush()
                    time.sleep(0.005)
                stdout, stderr = child.communicate(timeout=10)
            finally:
                if child.poll() is None:
                    child.kill()
            self.assertEqual(child.returncode, 0, stderr)
            self.assertEqual(json.loads(stdout)['sha256'], hashlib.sha256(RAW).hexdigest())
        self.assertEqual(self.target.read_bytes(), GOLD)
        self.source.write_bytes(GOLD)
        real_write = os.write
        calls = []

        def short(fd, data):
            calls.append(len(data))
            return real_write(fd, data[:2])

        with patch('suffix_name_messages.files.os.write', short):
            result = run('decode', self.source, self.target)
        self.assertGreater(len(calls), 1)
        self.assertEqual(result['output_bytes'], len(RAW))
        self.assertEqual(load(self.target.read_bytes()), [GOLD_OBJECT])

    def test_input_failure_preserves_existing_or_absent_destination(self):
        self.source.write_bytes(GOLD + GOLD[:-1])
        for contents in (b'keep', None):
            if contents is None:
                self.target.unlink()
            else:
                self.target.write_bytes(contents)
            command = CLI + ['decode', str(self.source), '-o', str(self.target)]
            result = subprocess.run(command, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, f'truncated at {len(GOLD) * 2 - 1}\n'.encode())
            if contents is None:
                self.assertFalse(self.target.exists())
            else:
                self.assertEqual(self.target.read_bytes(), contents)
            self.assertFalse(list(self.root.glob('*.stage')))

    def test_stdin_deadline_preserves_target(self):
        old = self.target.read_bytes()
        reader, writer = os.pipe()
        try:
            with patch('suffix_name_messages.files.time.monotonic', side_effect=(100, 161)):
                with self.assertRaisesRegex(FormatError, '^input_timeout at 0'):
                    run('encode', '-', self.target, stdin_fd=reader)
        finally:
            os.close(reader)
            os.close(writer)
        self.assertEqual(self.target.read_bytes(), old)
        self.assertFalse(list(self.root.glob('*.stage')))

    def test_target_identity_and_type(self):
        self.source.write_bytes(RAW)
        self.target.unlink()
        self.target.symlink_to(self.source)
        with self.assertRaisesRegex(FormatError, '^target_type at 0'):
            run('encode', self.source, self.target)
        self.target.unlink()
        os.mkfifo(self.target)
        with self.assertRaisesRegex(FormatError, '^target_type at 0'):
            run('encode', self.source, self.target)
        self.target.unlink()
        os.link(self.source, self.target)
        with self.assertRaisesRegex(FormatError, '^same_file at 0'):
            run('encode', self.source, self.target)
        self.assertEqual(self.source.read_bytes(), RAW)

    def test_input_mutation_detected_before_publication(self):
        self.source.write_bytes(RAW)
        old = self.target.read_bytes()
        with self.assertRaisesRegex(FormatError, '^input_changed'):
            run('encode', self.source, self.target, before_replace=lambda: self.source.write_bytes(b'changed'))
        self.assertEqual(self.target.read_bytes(), old)

    def test_publication_errors(self):
        self.source.write_bytes(RAW)
        old = self.target.read_bytes()
        with patch('suffix_name_messages.files.os.replace', side_effect=OSError('injected')):
            with self.assertRaisesRegex(FormatError, '^output_io'):
                run('encode', self.source, self.target)
        self.assertEqual(self.target.read_bytes(), old)
        self.assertFalse(list(self.root.glob('*.stage')))
        real_sync = os.fsync
        calls = []

        def sync(fd):
            calls.append(fd)
            if len(calls) == 2:
                raise OSError('directory sync failure')
            real_sync(fd)

        with patch('suffix_name_messages.files.os.fsync', sync):
            with self.assertRaisesRegex(FormatError, '^publication_uncertain'):
                run('encode', self.source, self.target)
        self.assertEqual(self.target.read_bytes(), GOLD)
        self.assertEqual(run('verify', self.target)['sha256'], hashlib.sha256(RAW).hexdigest())

    def test_kill_encode_decode_and_recover(self):
        for action, source, expected in (('encode', RAW, GOLD), ('decode', GOLD, RAW)):
            with self.subTest(action=action):
                self.source.write_bytes(source)
                old = self.target.read_bytes()
                command = CLI + [action, str(self.source), '-o', str(self.target)]
                ready, notify = os.pipe()
                release, writer = os.pipe()
                env = dict(os.environ, SNM_TEST_BEFORE_REPLACE=f'{notify},{release}')
                try:
                    with subprocess.Popen(command, env=env, pass_fds=(notify, release),
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                        try:
                            self.assertTrue(select.select([ready], [], [], 10)[0])
                            self.assertEqual(os.read(ready, 1), b'R')
                            stage, = self.root.glob('*.stage')
                            self.assertEqual(stage.read_bytes(), expected)
                            self.assertEqual(self.target.read_bytes(), old)
                            competitor = subprocess.run(command, capture_output=True, timeout=5)
                            self.assertEqual(competitor.returncode, 1)
                            self.assertEqual(competitor.stderr, b'busy at 0\n')
                            os.kill(child.pid, signal.SIGKILL)
                            stdout, stderr = child.communicate(timeout=5)
                            self.assertEqual(child.returncode, -signal.SIGKILL)
                            self.assertEqual((stdout, stderr), (b'', b''))
                            print(json.dumps(dict(action=action, killed_pid=child.pid, status=child.returncode,
                                                  unchanged_sha256=hashlib.sha256(old).hexdigest())), flush=True)
                        finally:
                            if child.poll() is None:
                                child.kill()
                finally:
                    for fd in (ready, notify, release, writer):
                        os.close(fd)
                self.assertEqual(self.target.read_bytes(), old)
                self.assertTrue(stage.exists())
                recovered = subprocess.run(command, capture_output=True, timeout=10)
                self.assertEqual(recovered.returncode, 0, recovered.stderr)
                self.assertEqual(json.loads(recovered.stdout)['sha256'], hashlib.sha256(RAW).hexdigest())
                self.assertEqual(self.target.read_bytes(), expected)
                self.assertFalse(stage.exists())
                if action == 'encode':
                    verified = subprocess.run(CLI + ['verify', str(self.target)], capture_output=True, timeout=10)
                    self.assertEqual(verified.returncode, 0, verified.stderr)
                    self.assertEqual(json.loads(verified.stdout)['sha256'], hashlib.sha256(RAW).hexdigest())
                else:
                    self.assertEqual(load(self.target.read_bytes()), [GOLD_OBJECT])

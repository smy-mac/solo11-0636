#!/usr/bin/env python3
"""Deterministic delivery-capacity probe for the opt-in SNM1 safe mode.

The fixture is fixed (no random input):

* ``A`` is the single label ``b'A' * 32``; ``B`` is ``b'B' * 32``.
* Message 1 asks A then B, both query type 1.  Message 2 asks only B.
* Both messages carry the same five records:
  1. owner A, type 1, payload A;
  2-4. owner root, type 1, payload A (three copies);
  5. owner B, type 2, empty opaque payload.

The historical encoder produces 130 and 125 byte frames (255 total).  Under
the opt-in question-free encoding the two frames must total at most 317 bytes
including header and CRC.

Protocol required by the task: one Python process per round encodes the two
messages and hands the stream to the incremental acceptance end and to the
ordinary v1 decoder.  One warmup round runs first, then three measured rounds
each in a brand-new process; the reported figure is the maximum of the three
actual delivered byte totals.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

LIMIT_BYTES = 317
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3
ACCEPT_CHUNK = 7

A_LABEL = b'A' * 32
B_LABEL = b'B' * 32


def build_messages():
    from suffix_name_messages import Message, Question, Record

    a = (A_LABEL,)
    b = (B_LABEL,)
    records = (
        Record(a, 1, a),
        Record((), 1, a),
        Record((), 1, a),
        Record((), 1, a),
        Record(b, 2, b''),
    )
    first = Message((Question(a, 1), Question(b, 1)), records)
    second = Message((Question(b, 1),), records)
    return first, second


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


def run_worker():
    """One process: encode both fixed messages and cross-check the wire."""
    from suffix_name_messages import Decoder, SafeDecoder, encode

    first, second = build_messages()
    messages = (first, second)

    legacy = [encode(message) for message in messages]
    frames = [encode(message, safe=True) for message in messages]
    stream = b''.join(frames)

    # 1) Incremental acceptance end, fed in fixed small chunks so the
    #    frame-granular incremental path (and its offset accounting) runs.
    accepted = []
    guarded = SafeDecoder(accepted.append)
    for start in range(0, len(stream), ACCEPT_CHUNK):
        guarded.feed(stream[start:start + ACCEPT_CHUNK])
    guarded.finish()
    if len(accepted) != 2:
        raise AssertionError(f'guarded acceptor delivered {len(accepted)} frames')
    for delivered, original in zip(accepted, messages, strict=True):
        if object_tuple(delivered) != object_tuple(original):
            raise AssertionError('guarded delivery differs from input object')

    # 2) The existing ordinary v1 decoder must read the standard frames.
    plain = []
    decoder = Decoder(plain.append)
    decoder.feed(stream)
    decoder.finish()
    if len(plain) != 2:
        raise AssertionError(f'ordinary decoder delivered {len(plain)} frames')
    for delivered, original in zip(plain, messages, strict=True):
        if object_tuple(delivered) != object_tuple(original):
            raise AssertionError('ordinary decode differs from input object')

    # 3) Each frame also passes the guarded acceptor on its own stream.
    for frame, original in zip(frames, messages, strict=True):
        single = []
        one = SafeDecoder(single.append)
        one.feed(frame)
        one.finish()
        if len(single) != 1 or object_tuple(single[0]) != object_tuple(original):
            raise AssertionError('single-frame guarded check failed')

    report = {
        'pid': os.getpid(),
        'legacy_frame_bytes': [len(frame) for frame in legacy],
        'safe_frame_bytes': [len(frame) for frame in frames],
        'total_bytes': len(stream),
        'guarded_frames': len(accepted),
        'plain_frames': len(plain),
        'accept_chunk': ACCEPT_CHUNK,
        'checks_passed': True,
    }
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0


def cgroup_limits():
    limits = {}
    cgroup = Path('/sys/fs/cgroup')
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            limits[name] = (cgroup / name).read_text().strip()
        except OSError:
            limits[name] = 'unknown'
    return limits


def run_worker_subprocess():
    command = [sys.executable or 'python3', '-B', str(Path(__file__).resolve()), '--worker']
    completed = subprocess.run(command, capture_output=True, timeout=120)
    if completed.returncode != 0:
        raise RuntimeError(
            'capacity worker failed: rc=%s\nstdout:\n%s\nstderr:\n%s'
            % (completed.returncode,
               completed.stdout.decode('utf-8', 'replace'),
               completed.stderr.decode('utf-8', 'replace')))
    lines = [line for line in completed.stdout.decode('utf-8', 'replace').splitlines()
             if line.strip().startswith('{')]
    if not lines:
        raise RuntimeError('capacity worker produced no JSON report')
    return json.loads(lines[-1])


def run_check():
    warmup = run_worker_subprocess()
    rounds = [run_worker_subprocess() for _ in range(MEASURED_ROUNDS)]
    totals = [round_report['total_bytes'] for round_report in rounds]
    worst = max(totals)
    workers_ok = bool(warmup.get('checks_passed')) and all(
        round_report.get('checks_passed') for round_report in rounds)
    report = {
        'kind': 'snm-safe-capacity',
        'limit_bytes': LIMIT_BYTES,
        'warmup_rounds': WARMUP_ROUNDS,
        'measured_rounds': MEASURED_ROUNDS,
        'warmup': warmup,
        'rounds': rounds,
        'measured_totals': totals,
        'max_total_bytes': worst,
        'deterministic': len(set(totals)) == 1,
        'within_limit': worst <= LIMIT_BYTES,
        'environment': {
            'python': sys.version.split()[0],
            'executable': sys.executable,
            'cgroup': cgroup_limits(),
            'cpu_count': os.cpu_count(),
        },
        'passed': workers_ok and worst <= LIMIT_BYTES,
    }
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', action='store_true',
                        help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        return run_worker()
    report = run_check()
    print(json.dumps(report, sort_keys=True), flush=True)
    return 0 if report['passed'] else 1


if __name__ == '__main__':
    sys.exit(main())

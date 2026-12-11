#!/usr/bin/env python3
"""Offline shard-exchange acceptance for SNM1 receipts.

Runs the full unittest regression (including tests/test_shards.py), then
executes the fixed four-slot scenario from tests/shard_scenario.py:

* one in-process warmup round;
* three measured rounds, each in a fresh Python process
  (``--round-worker``);
* reports the maximum across measured rounds of request count, repaired
  frame bytes and pending-receive storage peak.

The fixed scenario uses no random input and a fixed arrival order.  Exit
status is non-zero when the test suite or any acceptance bound fails.

Usage:
    python3 -B tools/verify_shards.py [--report-dir DIR] [--round-worker]
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

PYTHON = sys.executable or shutil.which('python3') or os.path.realpath('/proc/self/exe')
WARMUP_ROUNDS = 1
MEASURED_ROUNDS = 3
REQUEST_LIMIT = 2
REPAIR_BYTES_LIMIT = 215
STORAGE_LIMIT = 65_664


def cgroup_limits():
    limits = {}
    cgroup = Path('/sys/fs/cgroup')
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            limits[name] = (cgroup / name).read_text().strip()
        except OSError:
            limits[name] = 'unknown'
    return limits


def run_worker(index):
    """Entry point for a fresh-process measured round."""
    try:
        import shard_scenario

        metrics = shard_scenario.run_fixed_round()
        metrics['worker_index'] = index
        metrics['pid'] = os.getpid()
        print(json.dumps(metrics, sort_keys=True, allow_nan=False))
        return 0
    except BaseException:
        traceback.print_exc()
        return 1


def capture_tests():
    command = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests']
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=300)
    return dict(command=command, exit_status=result.returncode,
                stdout=result.stdout.decode('utf-8', 'replace'),
                stderr=result.stderr.decode('utf-8', 'replace'))


def run_round_subprocess(index):
    command = [PYTHON, '-B', str(ROOT / 'tools' / 'verify_shards.py'),
               '--round-worker', '--index', str(index)]
    result = subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, timeout=180)
    if result.returncode != 0:
        raise RuntimeError(
            f'round worker {index} exited {result.returncode}\n'
            f'stderr:\n{result.stderr.decode("utf-8", "replace")}\n'
            f'stdout:\n{result.stdout.decode("utf-8", "replace")}')
    lines = [line for line in result.stdout.decode('utf-8', 'replace').splitlines()
             if line.strip().startswith('{')]
    if not lines:
        raise RuntimeError(f'round worker {index} produced no JSON: {result.stdout!r}')
    metrics = json.loads(lines[-1])
    metrics['worker_stderr'] = result.stderr.decode('utf-8', 'replace')
    return metrics


def check_round(metrics):
    problems = []
    if metrics['requests'] > REQUEST_LIMIT:
        problems.append(f"requests {metrics['requests']} > {REQUEST_LIMIT}")
    if metrics['repair_bytes'] > REPAIR_BYTES_LIMIT:
        problems.append(f"repair_bytes {metrics['repair_bytes']} > {REPAIR_BYTES_LIMIT}")
    if metrics['storage_peak'] > STORAGE_LIMIT:
        problems.append(f"storage_peak {metrics['storage_peak']} > {STORAGE_LIMIT}")
    if metrics['delivery_order'] != [1, 2, 3, 0]:
        problems.append(f"delivery_order {metrics['delivery_order']} != [1,2,3,0]")
    if metrics['control_full_resend']['repair_bytes'] != 65_535:
        problems.append('control group did not carry 65,535 bytes')
    if metrics['outcome_counts'].get('rejected', 0) != 0:
        problems.append(f"unexpected rejections: {metrics['outcome_counts']}")
    return problems


def execute(report_dir=None):
    # Imported in-process for the warmup round; the measured rounds are fresh
    # processes so module/cache state cannot carry between measurements.
    import shard_scenario

    print('[verify_shards] running full unittest discovery ...', file=sys.stderr, flush=True)
    tests = capture_tests()
    print(f"[verify_shards] tests exit={tests['exit_status']}", file=sys.stderr, flush=True)
    if tests['exit_status'] != 0:
        print(tests['stderr'][-4000:], file=sys.stderr)

    print('[verify_shards] warmup round (in-process) ...', file=sys.stderr, flush=True)
    warmup = shard_scenario.run_fixed_round()
    warmup['round_kind'] = 'warmup-in-process'
    warmup_problems = check_round(warmup)
    if warmup_problems:
        raise RuntimeError('warmup round failed: ' + '; '.join(warmup_problems))

    measured = []
    for index in range(MEASURED_ROUNDS):
        print(f'[verify_shards] measured round {index + 1}/{MEASURED_ROUNDS} '
              f'(fresh process) ...', file=sys.stderr, flush=True)
        metrics = run_round_subprocess(index)
        problems = check_round(metrics)
        if problems:
            raise RuntimeError(f'measured round {index} failed: ' + '; '.join(problems))
        measured.append(metrics)

    for key in ('requests', 'repair_bytes', 'storage_peak'):
        values = [round_metrics[key] for round_metrics in measured]
        if len(set(values)) != 1:
            raise RuntimeError(f'{key} not deterministic across rounds: {values}')

    maxima = {
        'request_count': max(m['requests'] for m in measured),
        'repair_bytes': max(m['repair_bytes'] for m in measured),
        'pending_storage_peak_bytes': max(m['storage_peak'] for m in measured),
    }
    thresholds = {
        'request_count_max': REQUEST_LIMIT,
        'repair_bytes_max': REPAIR_BYTES_LIMIT,
        'pending_storage_peak_bytes_max': STORAGE_LIMIT,
    }
    checks = [
        dict(name='full unittest discovery (codec + files + shards)',
             passed=tests['exit_status'] == 0),
        dict(name='three small README frames delivered before the big frame',
             passed=all(m['delivery_order'] == [1, 2, 3, 0] for m in measured)),
        dict(name='big frame repaired within two receiver requests',
             passed=maxima['request_count'] <= REQUEST_LIMIT,
             observed=maxima['request_count'], limit=REQUEST_LIMIT),
        dict(name='repair carried at most 215 frame bytes (actual transmissions)',
             passed=maxima['repair_bytes'] <= REPAIR_BYTES_LIMIT,
             observed=maxima['repair_bytes'], limit=REPAIR_BYTES_LIMIT),
        dict(name='pending line-data storage peak within 65,664 bytes',
             passed=maxima['pending_storage_peak_bytes'] <= STORAGE_LIMIT,
             observed=maxima['pending_storage_peak_bytes'], limit=STORAGE_LIMIT),
        dict(name='control full resend carries 65,535 bytes',
             passed=all(m['control_full_resend']['repair_bytes'] == 65_535
                        for m in measured)),
        dict(name='deterministic fixed fixture and arrival order across rounds',
             passed=True),
        dict(name='no unexpected delivery rejections in acceptance scenario',
             passed=all(m['outcome_counts'].get('rejected', 0) == 0 for m in measured)),
    ]
    report = dict(
        kind='shard-acceptance-v1',
        command=[PYTHON, '-B', str(Path(__file__).resolve()), *sys.argv[1:]],
        runtime=dict(platform=sys.platform, python=sys.version,
                     python_executable=PYTHON, cgroup_limits=cgroup_limits(),
                     cpu_count=os.cpu_count()),
        workload=dict(
            big_frame_bytes=65_535, small_frame_bytes=43, small_copies=3,
            slots=4, big_mtu=shard_scenario.BIG_MTU,
            small_mtu=shard_scenario.SMALL_MTU,
            withheld_ranges=[list(r) for r in shard_scenario.WITHHELD],
            warmup_rounds=WARMUP_ROUNDS, measured_rounds=MEASURED_ROUNDS,
            driving='single Python process interleaving four slots per round',
            random_input=False),
        thresholds=thresholds,
        measurements=[
            dict(name='request_count', value=maxima['request_count'], unit='requests',
                 statistic='max over 3 fresh-process rounds'),
            dict(name='repair_bytes', value=maxima['repair_bytes'], unit='frame bytes',
                 statistic='max over 3 fresh-process rounds, resent bytes counted per '
                           'actual transmission, queue metadata excluded'),
            dict(name='pending_storage_peak',
                 value=maxima['pending_storage_peak_bytes'], unit='bytes',
                 statistic='max receiver reserved line-data accounting peak'),
        ],
        maxima=maxima,
        rounds=[warmup, *measured],
        checks=checks,
        tests=dict(exit_status=tests['exit_status'],
                   stdout_tail=tests['stdout'][-2000:],
                   stderr_tail=tests['stderr'][-6000:]),
    )
    if report_dir is not None:
        directory = Path(report_dir)
        directory.mkdir(parents=True, exist_ok=True)
        text = json.dumps(report, allow_nan=False, sort_keys=True) + '\n'
        (directory / 'report.json').write_text(text)
        (directory / 'unittest.stdout.log').write_text(tests['stdout'])
        (directory / 'unittest.stderr.log').write_text(tests['stderr'])
        (directory / 'report.sha256').write_text(
            __import__('hashlib').sha256(text.encode()).hexdigest() + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report-dir', type=Path, default=None)
    parser.add_argument('--round-worker', action='store_true',
                        help=argparse.SUPPRESS)
    parser.add_argument('--index', type=int, default=0, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.round_worker:
        return run_worker(args.index)
    try:
        report = execute(args.report_dir)
    except Exception:
        traceback.print_exc()
        return 1
    print(json.dumps(report, allow_nan=False, sort_keys=True))
    return 0 if all(check['passed'] for check in report['checks']) else 1


if __name__ == '__main__':
    sys.exit(main())

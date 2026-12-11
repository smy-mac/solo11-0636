#!/usr/bin/env python3
"""A/B throughput comparison: frozen baseline vs the submitted working tree.

Methodology (identical to the repository's offline acceptance benchmark):

* two independent *writable copies* on one filesystem -- the frozen copy is
  materialized from the verified baseline commit (36c0f30) with
  ``core.autocrlf=false`` so the blobs stay byte-faithful (the host's global
  ``core.autocrlf=true`` would otherwise make ``git archive`` emit CRLF);
  the candidate copy is a plain tree copy of the submitted repository;
* each copy runs its own ``tools/verify_baseline.py --isolated-work`` with the
  same Python interpreter; that entry compiles the copy, runs the full
  unittest suite, then executes one warm-up round and three measured rounds
  with seed 620513, two simultaneously released workers and the three
  128-frame fixture files per worker (768 compression+recovery pairs/round);
* timing and throughput are computed exactly as in verify_baseline (release to
  the last recovery publication, including read-back and fsyncs);
* the verdict compares the median throughput of the three measured rounds of
  each version against ``--min-ratio`` (default 1.15).

The process inherits the ambient cgroup resource limits (in the reference
environment: cpu.max 2 CPUs, memory.max 2048 MiB, pids.max 128); the limits
are recorded in the report. The harness only drives subprocesses and writes
its report under ``--report-dir``.

Exit status is 0 when both versions are healthy and the ratio gate passes.
"""
import argparse
import io
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_COMMIT = '36c0f302fbd27e374dffbd80c829043ad8f03eb0'
COPY_DIRS = ('suffix_name_messages', 'tests', 'tools')
WARMUP = 1
REPETITIONS = 3


def log(message):
    print(f'[compare] {message}', flush=True)


def read_cgroup_limits():
    info = {}
    cg_root = Path('/sys/fs/cgroup')
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            info[name] = (cg_root / name).read_text().strip()
        except OSError:
            info[name] = 'unknown'
    try:
        info['pids.current'] = (cg_root / 'pids.current').read_text().strip()
    except OSError:
        pass
    return info


def materialize_frozen(dest: Path):
    marker = dest / '.frozen-ready'
    if marker.exists() and (dest / 'suffix_name_messages' / 'codec.py').exists():
        return
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    proc = subprocess.run(
        ['git', '-c', 'core.autocrlf=false', 'archive', BASELINE_COMMIT],
        cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        log(f'baseline commit archive failed ({proc.stderr.decode().strip()}); '
            'falling back to HEAD')
        proc = subprocess.run(['git', '-c', 'core.autocrlf=false', 'archive', 'HEAD'],
                              cwd=str(ROOT), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, check=True)
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode='r:') as tar:
        tar.extractall(dest)
    marker.write_text(f'frozen baseline {BASELINE_COMMIT}\n')


def copy_candidate(src: Path, dest: Path):
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for name in COPY_DIRS:
        shutil.copytree(src / name, dest / name,
                       ignore=shutil.ignore_patterns('__pycache__', '*.pyc', '.pytest_cache'))


def parse_final_report(stdout: str):
    report = None
    for line in reversed(stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(candidate, dict) and 'rounds' in candidate and 'measurements' in candidate:
            report = candidate
            break
    return report


def run_version(label: str, tree: Path, work: Path, timeout: int):
    # The benchmark creates round-*/<worker> directories with mkdir; a reused
    # work root from an earlier harness invocation must not crash it, and the
    # spec asks for fresh working directories per measurement.
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True, exist_ok=True)
    command = [sys.executable, '-B', str(tree / 'tools' / 'verify_baseline.py'),
               '--isolated-work', str(work)]
    env = dict(os.environ)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    log(f'run {label}: {command[0]} {command[1]} ... (cwd={tree})')
    started = time.monotonic()
    try:
        proc = subprocess.run(command, cwd=str(tree), env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout)
    except subprocess.TimeoutExpired as error:
        return dict(label=label, tree=str(tree), work=str(work), healthy=False,
                    error='timeout', elapsed=time.monotonic() - started,
                    stdout_tail=(error.stdout or b'')[-4000:].decode('utf-8', 'replace')
                    if isinstance(error.stdout, bytes) else '')
    elapsed = time.monotonic() - started
    stdout = proc.stdout.decode('utf-8', 'replace')
    stderr = proc.stderr.decode('utf-8', 'replace')
    report = parse_final_report(stdout)
    if report is None:
        return dict(label=label, tree=str(tree), work=str(work), healthy=False,
                    returncode=proc.returncode, elapsed=elapsed,
                    stderr_tail=stderr[-4000:], stdout_tail=stdout[-4000:])

    rounds = []
    for index, round_info in enumerate(report.get('rounds', [])):
        rss = round_info.get('worker_peak_rss_kib', {})
        rounds.append(dict(
            index=index, warmup=index < WARMUP,
            seconds=round_info.get('seconds'),
            throughput=round_info.get('throughput'),
            worker_peak_rss_kib=rss,
            peak_rss_kib=max(rss.values()) if rss else None))
    measured = [r['throughput'] for r in rounds if not r['warmup'] and r['throughput']]
    median = statistics.median(measured) if measured else None
    peak_rss = max((r['peak_rss_kib'] or 0) for r in rounds) if rounds else None
    test_exit = (report.get('test') or {}).get('exit_status')
    healthy = proc.returncode == 0 and test_exit == 0 and len(measured) == REPETITIONS and median
    log(f'{label}: median={median:.1f} pairs/s  rounds='
        + ', '.join(f"{r['throughput']:.0f}" for r in rounds)
        + f'  test_exit={test_exit} peak_rss={peak_rss} KiB  elapsed={elapsed:.1f}s')
    return dict(label=label, tree=str(tree), work=str(work), healthy=healthy,
                returncode=proc.returncode, test_exit=test_exit, elapsed=elapsed,
                median_throughput=median, measured_throughputs=measured,
                rounds=rounds, peak_rss_kib=peak_rss,
                isolated_import=report.get('isolated_import'),
                stderr_tail=stderr[-2000:])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work-root', default='/tmp/snm-compare',
                        help='common root for the two copies and run work dirs '
                             '(must be one filesystem for both versions)')
    parser.add_argument('--report-dir', default=None,
                        help='directory for compare-report.json (default: <work-root>/report)')
    parser.add_argument('--candidate-root', default=str(ROOT),
                        help='submitted tree to copy (default: repository root)')
    parser.add_argument('--frozen-root', default=None,
                        help='existing frozen tree; otherwise materialize BASELINE_COMMIT')
    parser.add_argument('--sessions', type=int, default=1,
                        help='number of independent A/B sessions (default 1, the spec)')
    parser.add_argument('--min-ratio', type=float, default=1.15)
    parser.add_argument('--timeout', type=int, default=900)
    parser.add_argument('--keep-copies', action='store_true', default=True)
    args = parser.parse_args()

    work_root = Path(args.work_root)
    work_root.mkdir(parents=True, exist_ok=True)
    report_dir = Path(args.report_dir) if args.report_dir else work_root / 'report'
    report_dir.mkdir(parents=True, exist_ok=True)

    frozen_tree = Path(args.frozen_root) if args.frozen_root else work_root / 'frozen-tree'
    candidate_tree = work_root / 'candidate-tree'
    log(f'python={sys.version.split()[0]} executable={sys.executable}')
    log(f'platform={platform.platform()} machine={platform.machine()} cpu_count={os.cpu_count()}')
    limits = read_cgroup_limits()
    log('cgroup limits: ' + json.dumps(limits, sort_keys=True))

    if args.frozen_root:
        log(f'using provided frozen tree {frozen_tree}')
    else:
        materialize_frozen(frozen_tree)
        log(f'frozen copy ready at {frozen_tree}')
    copy_candidate(Path(args.candidate_root), candidate_tree)
    log(f'candidate copy ready at {candidate_tree}')

    sessions = []
    gate_passed_all = True
    for session in range(args.sessions):
        run_root = work_root / 'runs' / f'session-{session}'
        frozen_result = run_version('frozen', frozen_tree, run_root / 'frozen-work', args.timeout)
        candidate_result = run_version('candidate', candidate_tree, run_root / 'candidate-work',
                                       args.timeout)
        ratio = (candidate_result.get('median_throughput') / frozen_result['median_throughput']
                 if frozen_result.get('median_throughput') and candidate_result.get('median_throughput')
                 else None)
        passed = bool(frozen_result.get('healthy') and candidate_result.get('healthy')
                      and ratio is not None and ratio >= args.min_ratio)
        gate_passed_all = gate_passed_all and passed
        session_report = dict(session=session, min_ratio=args.min_ratio, ratio=ratio,
                             passed=passed, frozen=frozen_result, candidate=candidate_result)
        sessions.append(session_report)
        log(f'SESSION {session}: frozen_median={frozen_result.get("median_throughput")} '
            f'candidate_median={candidate_result.get("median_throughput")} '
            f'ratio={ratio:.4f}' if ratio else f'SESSION {session}: could not compute ratio')
        log(f'SESSION {session} GATE {"PASS" if passed else "FAIL"} '
            f'(required >= {args.min_ratio})')

    if args.sessions == 1:
        verdict_ratio = sessions[0]['ratio']
        verdict_passed = sessions[0]['passed']
    else:
        frozen_medians = [s['frozen']['median_throughput'] for s in sessions
                          if s['frozen'].get('median_throughput')]
        candidate_medians = [s['candidate']['median_throughput'] for s in sessions
                            if s['candidate'].get('median_throughput')]
        verdict_ratio = (statistics.median(candidate_medians) / statistics.median(frozen_medians)
                         if frozen_medians and candidate_medians else None)
        verdict_passed = gate_passed_all and verdict_ratio is not None and verdict_ratio >= args.min_ratio

    report = dict(
        kind='snm-ab-throughput-comparison-v1',
        generated_at=time.strftime('%Y-%m-%dT%H:%M:%S%z'),
        baseline_commit=BASELINE_COMMIT,
        candidate_root=str(Path(args.candidate_root).resolve()),
        python=sys.version, python_executable=sys.executable,
        platform=platform.platform(), machine=platform.machine(),
        cpu_count=os.cpu_count(), cgroup_limits=limits,
        methodology=dict(seed=620513, files=('shared', 'opaque', 'chain'),
                         frames_per_file=128, workers=2, warmup_rounds=WARMUP,
                         measured_rounds=REPETITIONS, pairs_per_round=768,
                         timing='simultaneous release -> last recovery publication, '
                                'including read-back and syncs; fixture prep and '
                                'independent comparison outside window'),
        min_ratio=args.min_ratio, sessions=sessions,
        verdict=dict(ratio=verdict_ratio, passed=bool(verdict_passed),
                     sessions=args.sessions,
                     criterion='median(candidate measured rounds) >= '
                               f'{args.min_ratio} * median(frozen measured rounds) per session'))
    text = json.dumps(report, allow_nan=False, sort_keys=True, indent=2)
    (report_dir / 'compare-report.json').write_text(text + '\n')
    print('COMPARE_JSON ' + json.dumps(dict(
        report=str(report_dir / 'compare-report.json'),
        ratio=verdict_ratio, passed=bool(verdict_passed),
        frozen_median=sessions[-1]['frozen'].get('median_throughput'),
        candidate_median=sessions[-1]['candidate'].get('median_throughput')),
        sort_keys=True), flush=True)
    log(f'report written to {report_dir / "compare-report.json"}')
    return 0 if verdict_passed else 1


if __name__ == '__main__':
    sys.exit(main())

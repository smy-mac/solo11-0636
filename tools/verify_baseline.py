#!/usr/bin/env python3
"""Offline correctness, crash recovery and two-process baseline."""
import argparse
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import random
import select
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
SEED = 620513
FILES = ('shared', 'opaque', 'chain')
FRAMES = 128
PYTHON = sys.executable or shutil.which("python3") or os.path.realpath("/proc/self/exe")
CONCURRENCY = 2
WARMUP = 1
REPETITIONS = 3
RECORDS = FRAMES * len(FILES) * CONCURRENCY


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def runtime():
    cgroup = Path('/sys/fs/cgroup')
    limits = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        try:
            limits[name] = (cgroup / name).read_text().strip()
        except OSError:
            limits[name] = 'unknown'
    sockets = {}
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            with socket.socket(family, socket.SOCK_STREAM):
                sockets[family.name] = 'socket admitted; external isolation unknown'
        except OSError as error:
            sockets[family.name] = errno.errorcode.get(error.errno, str(error.errno))
    return dict(execution_platform=platform.platform(), architecture=platform.machine(),
                execution_machine=platform.node(), host_platform='unknown', python=sys.version,
                python_executable=PYTHON, image=os.getenv('SNM_BASELINE_IMAGE', 'unknown'),
                image_digest=os.getenv('SNM_BASELINE_IMAGE_DIGEST', 'unknown'),
                limits=limits, network_socket_probe=sockets)


def fixtures(worker):
    from oracle import dump

    rng = random.Random(SEED + worker)
    shared, opaque, chain = [], [], []
    for index in range(FRAMES):
        suffix = (b'Sales', b'Directory', b'Local')
        owner = (b'node-00',) + suffix
        names = tuple(((f'node-{i:02}'.encode(),) + suffix, 2) for i in range(12))
        shared.append(dump(names, ((owner, 1, suffix), (owner, 7, bytes([index])))))
        low = tuple(((rng.randbytes(19), rng.randbytes(27)), 42) for _ in range(8))
        payload = bytes(range(256)) + rng.randbytes(128)
        opaque.append(dump(low, ((low[0][0], 65535, payload), ((), 0, b''))))
        name = (b'chain-' + rng.randbytes(9),)
        nested = []
        initial = name
        for depth in range(10):
            name = (bytes([depth, index]),) + name
            nested.append(((), 1, name))
        chain.append(dump(((initial, 1),), tuple(nested)))
    return dict(zip(FILES, map(b''.join, (shared, opaque, chain))))


def worker(directory, start_fd, ready_fd, log):
    try:
        from suffix_name_messages.files import run

        os.write(ready_fd, b'R')
        os.close(ready_fd)
        check(os.read(start_fd, 1) == b'G', 'start barrier closed')
        os.close(start_fd)
        counters = []
        for name in FILES:
            source = directory / (name + '.raw')
            packed = directory / (name + '.packed')
            restored = directory / (name + '.restored')
            counters.append((run('encode', source, packed), run('decode', packed, restored)))
        completed = time.monotonic_ns()
        log.write_text(json.dumps(dict(completed=completed, counters=counters)))
    except BaseException:
        traceback.print_exc()
        os._exit(1)
    os._exit(0)


def _close_pipes(*fds):
    for fd in fds:
        os.close(fd)


def run_round(directory, inputs):
    from oracle import load

    deadline = time.monotonic() + 90
    workers = []
    for i, workload in enumerate(inputs):
        work = directory / str(i)
        work.mkdir(parents=True)
        for name, data in workload.items():
            (work / (name + '.raw')).write_bytes(data)
        workers.append(work)

    start_r, start_w = os.pipe()
    ready_r, ready_w = os.pipe()
    pending = {}
    usage = {}
    try:
        for work in workers:
            pid = os.fork()
            if pid == 0:
                _close_pipes(start_w, ready_r)
                worker(work, start_r, ready_w, work / 'worker.json')
            pending[pid] = work
        for _ in workers:
            check(select.select([ready_r], [], [], max(0, deadline - time.monotonic()))[0]
                  and os.read(ready_r, 1) == b'R', 'worker ready timeout')
        started = time.monotonic_ns()
        check(os.write(start_w, b'G' * len(workers)) == len(workers), 'short barrier release')
        while pending:
            for pid in list(pending):
                reaped, status, resources = os.wait4(pid, os.WNOHANG)
                if reaped:
                    pending.pop(pid)
                    check(reaped == pid and os.waitstatus_to_exitcode(status) == 0,
                          f'worker {pid} exited with wait status {status}')
                    usage[pid] = resources.ru_maxrss
            if pending:
                check(time.monotonic() < deadline, 'worker round exceeded 90 seconds')
                time.sleep(0.005)
    finally:
        _close_pipes(start_r, start_w, ready_r, ready_w)
        for pid in pending:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for pid in pending:
            os.wait4(pid, 0)

    kernel = platform.system()
    check(kernel in ('Linux', 'Darwin'), f'unknown ru_maxrss unit on {kernel}')
    divisor = 1024 if kernel == 'Darwin' else 1
    rss = {pid: value / divisor for pid, value in usage.items()}
    check(all(math.isfinite(value) and value > 0 for value in rss.values()), 'invalid ru_maxrss')
    latest = started
    sizes = []
    for work, workload in zip(workers, inputs):
        log = json.loads((work / 'worker.json').read_text())
        latest = max(latest, log['completed'])
        groups = {}
        for name, (encoded, decoded) in zip(FILES, log['counters'], strict=True):
            expected = workload[name]
            restored = (work / (name + '.restored')).read_bytes()
            packed = (work / (name + '.packed')).read_bytes()
            check(load(restored) == load(expected) and restored == expected, f'{name}: oracle mismatch')
            check(all(entry['sha256'] == sha(expected) and entry['frames'] == FRAMES
                      for entry in (encoded, decoded)), f'{name}: production counters mismatch')
            if name == 'shared':
                size_at_9 = int.from_bytes(packed[5:9], 'little')
                marker = 13 + len(b'\x07node-00\x05Sales\x09Directory\x05Local\0\x02\0\x07node-01')
                check(marker + 3 < size_at_9 and packed[marker:marker + 3] == b'\x80\x15\0'
                      and len(packed) < len(expected), 'shared group lacks effective backwards compression')
            groups[name] = dict(raw_bytes=len(expected), compressed_bytes=len(packed), restored_bytes=len(restored))
        sizes.append(groups)
    seconds = (latest - started) / 1e9
    check(time.monotonic() < deadline and 0 < seconds <= 90, 'invalid round timing')
    result = dict(seconds=seconds, throughput=RECORDS / seconds, worker_peak_rss_kib=rss, sizes=sizes)
    print(json.dumps(result, sort_keys=True), flush=True)
    return result


def capture(command, *, cwd, timeout):
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          start_new_session=True) as child:
        try:
            out, err = child.communicate(timeout=timeout)
        except BaseException:
            os.killpg(child.pid, signal.SIGKILL)
            out, err = child.communicate()
            if not isinstance(sys.exc_info()[1], subprocess.TimeoutExpired):
                raise
            err += b'\nbaseline command exceeded its deadline\n'
    return dict(command=command, exit_status=child.returncode, stdout=out.decode('utf-8', 'replace'),
                stderr=err.decode('utf-8', 'replace'))


def repair_worker(archive, repair, log):
    """One isolated worker: create material, then resolve every adjacent pair."""
    from suffix_name_messages import create_repair, restore_frames

    try:
        report = create_repair(archive, repair)
        starts, frame_bytes = repair_frames(archive.read_bytes())
        damaged = archive.with_suffix('.damaged')
        real = os.pread
        reads = []
        for index in range(len(frame_bytes) - 1):
            data = bytearray(archive.read_bytes())
            for position in (index, index + 1):
                start = starts[position]
                data[start:start + len(frame_bytes[position])] = bytes(len(frame_bytes[position]))
            damaged.write_bytes(data)
            counter = [0]

            def counted(fd, size, offset):
                chunk = real(fd, size, offset)
                counter[0] += len(chunk)
                return chunk

            from unittest.mock import patch
            with patch('os.pread', counted):
                items = restore_frames(repair, damaged, [index + 1, index])
            check([item.frame for item in items] == [frame_bytes[index + 1], frame_bytes[index]],
                  f'restored pair {index} differs from the original wire')
            check([item.offset for item in items] == [starts[index + 1], starts[index]],
                  f'restored pair {index} has wrong offsets')
            reads.append(counter[0])
        log.write_text(json.dumps(dict(repair_bytes=report['repair_bytes'],
                                       max_read_bytes=max(reads), pairs=len(reads))))
    except BaseException:
        traceback.print_exc()
        os._exit(1)
    os._exit(0)


def repair_frames(stream):
    starts, frames, cursor = [], [], 0
    while cursor < len(stream):
        length = int.from_bytes(stream[cursor + 5:cursor + 9], 'little')
        starts.append(cursor)
        frames.append(stream[cursor:cursor + length])
        cursor += length
    check(cursor == len(stream) and sum(map(len, frames)) == len(stream), 'repair fixture split failed')
    return starts, frames


def repair_fixture():
    """Worker-0 benchmark sample with the specified opaque payload substitution."""
    sys.path.insert(0, str(ROOT / 'tests'))
    from oracle import dump
    from suffix_name_messages import Decoder, Message, Record, encode

    rng = random.Random(SEED)
    raw = {name: [] for name in FILES}
    for index in range(FRAMES):
        suffix = (b'Sales', b'Directory', b'Local')
        owner = (b'node-00',) + suffix
        names = tuple(((f'node-{i:02}'.encode(),) + suffix, 2) for i in range(12))
        raw['shared'].append(dump(names, ((owner, 1, suffix), (owner, 7, bytes([index])))))
        low = tuple(((rng.randbytes(19), rng.randbytes(27)), 42) for _ in range(8))
        payload = bytes(range(256)) + rng.randbytes(128)
        raw['opaque'].append(dump(low, ((low[0][0], 65535, payload), ((), 0, b''))))
        name = (b'chain-' + rng.randbytes(9),)
        nested, initial = [], name
        for depth in range(10):
            name = (bytes([depth, index]),) + name
            nested.append(((), 1, name))
        raw['chain'].append(dump(((initial, 1),), tuple(nested)))

    substitution = random.Random(SEED)
    frames = []
    for name in FILES:
        messages = []
        decoder = Decoder(messages.append, compressed=False)
        source = b''.join(raw[name])
        for start in range(0, len(source), 65536):
            decoder.feed(source[start:start + 65536])
        decoder.finish()
        for message in messages:
            if name == 'opaque':
                replacement = substitution.randbytes(4096)
                message = Message(message.questions, tuple(
                    Record(item.owner, item.type, replacement if item.type == 65535 else item.payload)
                    for item in message.records))
            encoded = encode(message)
            check(len(encoded) <= 65535, 'repair fixture frame is too long')
            frames.append(encoded)
    return b''.join(frames)


def run_repair_round(directory):
    """Four fresh processes: one warmup and three measured runs, serial requests."""
    archive = directory / 'benchmark.snm'
    archive.write_bytes(repair_fixture())
    results = []
    for round_index in range(WARMUP + REPETITIONS):
        repair = directory / f'repair-{round_index}.snp'
        log = directory / f'repair-{round_index}.json'
        pid = os.fork()
        if pid == 0:
            repair_worker(archive, repair, log)
        _, status = os.waitpid(pid, 0)
        check(os.waitstatus_to_exitcode(status) == 0, f'repair worker {round_index} failed')
        results.append(json.loads(log.read_text()))
    measured = results[WARMUP:]
    return dict(repair_bytes=max(entry['repair_bytes'] for entry in measured),
                max_read_bytes=max(entry['max_read_bytes'] for entry in measured),
                pairs=measured[0]['pairs'], rounds=results)


def execute(root):
    import compileall

    sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]
    import suffix_name_messages

    check(Path(suffix_name_messages.__file__).resolve().is_relative_to(ROOT), 'wrong production import')
    os.environ['PYTHONPYCACHEPREFIX'] = str(root / 'bytecode')
    sys.pycache_prefix = os.environ['PYTHONPYCACHEPREFIX']
    for folder in ('suffix_name_messages', 'tests', 'tools'):
        check(compileall.compile_dir(ROOT / folder, quiet=1, force=True), f'compile failed: {folder}')
    test = capture([PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v'], cwd=ROOT, timeout=100)
    print(json.dumps({'tests': test}), flush=True)
    check(test['exit_status'] == 0, 'test suite failed')
    inputs = [fixtures(i) for i in range(CONCURRENCY)]
    rounds = [run_round(root / f'round-{i}', inputs) for i in range(WARMUP + REPETITIONS)]
    measured = rounds[WARMUP:]
    throughput = statistics.median(entry['throughput'] for entry in measured)
    peak = max(value for entry in measured for value in entry['worker_peak_rss_kib'].values())
    repair_root = root / 'repair'
    repair_root.mkdir()
    repair = run_repair_round(repair_root)
    check(repair['pairs'] == 383, 'repair acceptance covered the wrong pair count')
    check(repair['repair_bytes'] <= 330_000, 'repair material exceeds its capacity limit')
    check(repair['max_read_bytes'] <= 27_200, 'local recovery read exceeds its byte budget')
    check(all(math.isfinite(value) and value > 0 for value in (throughput, peak)), 'invalid measurements')
    return dict(kind='systems-baseline-v1', workload=dict(records=RECORDS, concurrency=CONCURRENCY,
                warmup=WARMUP, repetitions=REPETITIONS, seed=SEED, frames_per_file=FRAMES,
                files_per_worker=len(FILES), io_block_bytes=65536,
                inputs=[{name: dict(bytes=len(data), sha256=sha(data)) for name, data in workload.items()}
                        for workload in inputs]),
                repair=repair,
                checks=[dict(name=name, passed=True) for name in (
                    'compile and production import', 'golden wire, independent oracle and valid incremental streams',
                    'malformed frames, limits and terminal reset', 'atomic rejection and competing writer exclusion',
                    'SIGKILL before publication for encode and decode, followed by recovery',
                    'concurrent mixed conversions with independently verified recovery',
                    'sealed repair material, localized adjacent-pair recovery and capacity limits')],
                measurements=[dict(name='throughput', value=throughput, unit='messages/s'),
                              dict(name='peak_rss', value=peak, unit='KiB'),
                              dict(name='repair_bytes', value=repair['repair_bytes'], unit='bytes'),
                              dict(name='repair_max_read', value=repair['max_read_bytes'], unit='bytes')],
                rounds=rounds, rss_scope='maximum lifecycle ru_maxrss from wait4 for six measured worker PIDs',
                test=test, isolated_import=str(suffix_name_messages.__file__))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--isolated-work', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.isolated_work is not None:
        print(json.dumps(execute(args.isolated_work), allow_nan=False))
        return 0

    sys.path.insert(0, str(ROOT))
    import suffix_name_messages

    imported = Path(suffix_name_messages.__file__).resolve()
    check(imported.is_relative_to(ROOT), 'wrong workspace production import')
    environment = runtime()
    with tempfile.TemporaryDirectory(prefix='snm-baseline-') as directory:
        scratch = Path(directory)
        copy = scratch / 'source'
        for name in ('suffix_name_messages', 'tests', 'tools'):
            shutil.copytree(ROOT / name, copy / name, ignore=shutil.ignore_patterns('__pycache__'))
        source_files = {str(path.relative_to(copy)): sha(path.read_bytes())
                        for path in sorted(copy.rglob('*.py'))}
        result = capture([PYTHON, '-B', str(copy / 'tools/verify_baseline.py'),
                          '--isolated-work', str(scratch)], cwd=copy, timeout=600)
    report = dict(kind='systems-baseline-v1', checks=[dict(name='complete baseline', passed=False)], measurements=[])
    if result['exit_status'] == 0:
        report = json.loads(result['stdout'].strip().splitlines()[-1])
    report.update(runtime=environment, workspace_import=str(imported), source_sha256=source_files,
                  command=[PYTHON, '-B', *sys.argv], execution=result)
    text = json.dumps(report, allow_nan=False, sort_keys=True)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        for filename, content in (('report.json', text + '\n'), ('stdout.log', result['stdout']),
                                  ('stderr.log', result['stderr']), ('report.sha256', sha((text + '\n').encode()) + '\n')):
            (args.report_dir / filename).write_text(content)
    print(text)
    return int(result['exit_status'] != 0)


if __name__ == '__main__':
    sys.exit(main())

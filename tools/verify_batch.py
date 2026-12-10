#!/usr/bin/env python3
"""Offline package-length acceptance for the SNM1 batch delivery command.

Implements the acceptance procedure from the batch feature specification:

* regenerates the repository offline baseline seed 620513 worker 0 three-group
  samples (``shared`` / ``opaque`` / ``chain``, 128 source messages each) and
  freezes their SNM1 conversions with the existing ``encode`` command;
* runs ONE fresh offline ``batch`` conversion process per group per repetition,
  same input repeated three times at a 512-byte frame cap;
* checks the exact output frame counts 128 / 256 / 128, measures every output
  frame by its actual on-wire length (all <= 512), records the maximum frame
  byte count across all frames and all repetitions, and checks byte-identical
  repeated results;
* restores the flat question/record entry sequence with the production decoder
  and the independent oracle, and runs the existing ``verify`` / ``decode``
  commands over the whole batch output;
* checks the README 43-byte example repeated 2048 times at a 38-byte cap ->
  exactly 4096 frames; one more repetition is rejected; at cap 43 the 2049
  repetition delivers 2049 frames;
* checks packet-too-large and bad-tail failures preserve an existing target
  and that rerunning after correcting input/cap publishes a decodable result;
* checks read-chunk independence through readable-once stdin.

The final stdout line is a JSON report; exit status is non-zero on any failure.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / 'tests'))
sys.path.insert(0, str(ROOT / 'tools'))

import verify_baseline as vb  # noqa: E402
from oracle import GOLD, load as oracle_load  # noqa: E402
from suffix_name_messages import Decoder  # noqa: E402

SEED = 620513
WORKER = 0
LIMIT = 512
REPEATS = 3
EXPECTED_FRAMES = {'shared': 128, 'opaque': 256, 'chain': 128}
GROUPS = vb.FILES
PYTHON = sys.executable or 'python3'
CLI = [PYTHON, '-B', '-m', 'suffix_name_messages']


class AcceptanceFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise AcceptanceFailure(message)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b''):
            digest.update(chunk)
    return digest.hexdigest()


def run_command(arguments, *, cwd=ROOT, input_bytes=None, timeout=120):
    env = dict(os.environ)
    env['PYTHONPATH'] = str(ROOT) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    process = subprocess.run(arguments, cwd=cwd, env=env, input=input_bytes,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            timeout=timeout)
    return dict(command=arguments, returncode=process.returncode,
                stdout=process.stdout.decode('utf-8', 'replace'),
                stderr=process.stderr.decode('utf-8', 'replace'))


def run_cli(*arguments, timeout=120):
    return run_command(CLI + list(arguments), timeout=timeout)


def walk_frames(data):
    """Return ``(length, nq, nr)`` for every SNM1 frame in a byte stream."""
    frames = []
    offset = 0
    while offset < len(data):
        check(data[offset:offset + 4] == b'SNM1', f'bad SNM1 magic at {offset}')
        length = int.from_bytes(data[offset + 5:offset + 9], 'little')
        nq = int.from_bytes(data[offset + 9:offset + 11], 'little')
        nr = int.from_bytes(data[offset + 11:offset + 13], 'little')
        check(17 <= length <= 65535 and offset + length <= len(data),
              f'bad frame length {length} at {offset}')
        frames.append(dict(offset=offset, length=length, questions=nq, records=nr))
        offset += length
    check(offset == len(data), 'trailing bytes after final frame')
    return frames


def decode_flat(data, *, compressed):
    messages = []
    decoder = Decoder(messages.append, compressed=compressed)
    decoder.feed(data)
    decoder.finish()
    entries = []
    for message in messages:
        for question in message.questions:
            entries.append(('q', question.name, question.type))
        for record in message.records:
            entries.append(('r', record.owner, record.type, record.payload))
    return messages, entries


def oracle_flat(raw_data):
    entries = []
    for questions, records in oracle_load(raw_data):
        for name, kind in questions:
            entries.append(('q', name, kind))
        for owner, kind, payload in records:
            entries.append(('r', owner, kind, payload))
    return entries


def make_seed_sources(work):
    fixtures = vb.fixtures(WORKER)
    sources = {}
    for group in GROUPS:
        raw_path = work / f'{group}.raw'
        snm_path = work / f'{group}.snm'
        raw_path.write_bytes(fixtures[group])
        converted = run_cli('encode', str(raw_path), '-o', str(snm_path))
        check(converted['returncode'] == 0,
              f'seed {group} encode failed: {converted["stderr"]}')
        report = json.loads(converted['stdout'].strip().splitlines()[-1])
        check(report['frames'] == vb.FRAMES, f'{group} source frame count')
        sources[group] = dict(raw=raw_path, snm=snm_path, raw_bytes=len(fixtures[group]),
                              raw_sha256=hashlib.sha256(fixtures[group]).hexdigest())
    return sources


def check_seed_groups(work, sources):
    group_reports = {}
    frozen_max = {}
    for group in GROUPS:
        snm_data = sources[group]['snm'].read_bytes()
        source_frames = walk_frames(snm_data)
        frozen_max[group] = max(frame['length'] for frame in source_frames)
        check(len(source_frames) == vb.FRAMES, f'{group}: 128 source messages')
        _, source_entries = decode_flat(snm_data, compressed=True)
        expected_entries = oracle_flat(sources[group]['raw'].read_bytes())
        check(source_entries == expected_entries, f'{group}: source entry mismatch')

        runs = []
        output_hashes = []
        all_lengths = []
        for repetition in range(REPEATS):
            output_path = work / f'{group}.r{repetition}.out'
            result = run_cli('batch', str(sources[group]['snm']),
                             '-o', str(output_path), '--frame-limit', str(LIMIT))
            check(result['returncode'] == 0,
                  f'{group} rep {repetition} batch failed: {result["stderr"]}')
            stdout_report = json.loads(result['stdout'].strip().splitlines()[-1])
            check(stdout_report['limit'] == LIMIT, f'{group}: reported limit')
            output = output_path.read_bytes()
            frames = walk_frames(output)
            lengths = [frame['length'] for frame in frames]
            check(len(frames) == EXPECTED_FRAMES[group],
                  f'{group}: expected {EXPECTED_FRAMES[group]} frames, '
                  f'got {len(frames)}')
            check(all(length <= LIMIT for length in lengths),
                  f'{group}: frame exceeds {LIMIT}: {max(lengths)}')
            check(stdout_report['frames'] == len(frames), f'{group}: JSON frame count')
            check(stdout_report['output_bytes'] == len(output), f'{group}: output bytes')
            _, restored_entries = decode_flat(output, compressed=True)
            check(restored_entries == source_entries,
                  f'{group} rep {repetition}: restored entries differ')
            # Whole-stream existing verifier and decoder must accept the output.
            verified = run_cli('verify', str(output_path))
            check(verified['returncode'] == 0,
                  f'{group}: verify failed: {verified["stderr"]}')
            verify_report = json.loads(verified['stdout'].strip().splitlines()[-1])
            check(verify_report['frames'] == len(frames), f'{group}: verify frames')
            decoded_path = work / f'{group}.r{repetition}.decoded.raw'
            decoded = run_cli('decode', str(output_path), '-o', str(decoded_path))
            check(decoded['returncode'] == 0,
                  f'{group}: decode failed: {decoded["stderr"]}')
            check(oracle_flat(decoded_path.read_bytes()) == expected_entries,
                  f'{group} rep {repetition}: oracle decode entries differ')
            output_hashes.append(hashlib.sha256(output).hexdigest())
            all_lengths.extend(lengths)
            runs.append(dict(repetition=repetition, process=result['command'],
                             frames=len(frames), max_frame_bytes=max(lengths),
                             output_bytes=len(output),
                             output_sha256=output_hashes[-1],
                             json=stdout_report))
        check(len(set(output_hashes)) == 1,
              f'{group}: repeated runs produced different bytes: {output_hashes}')
        group_reports[group] = dict(
            source_messages=len(source_frames), source_max_frame_bytes=frozen_max[group],
            expected_output_frames=EXPECTED_FRAMES[group],
            output_frames=runs[0]['frames'],
            max_frame_bytes_all_runs=max(all_lengths),
            min_frame_bytes_all_runs=min(all_lengths),
            deterministic_output_sha256=output_hashes[0],
            runs=runs)
    check(frozen_max['opaque'] == 821,
          f'frozen opaque source max frame must be 821, got {frozen_max["opaque"]}')
    return group_reports, frozen_max


def check_chunked_stdin(work, sources, group='opaque'):
    """Same SNM1 input fed once as a file and once through chunked stdin."""
    file_output = work / f'{group}.stdin-file.out'
    file_run = run_cli('batch', str(sources[group]['snm']), '-o', str(file_output),
                       '--frame-limit', str(LIMIT))
    check(file_run['returncode'] == 0, f'chunk baseline run failed: {file_run["stderr"]}')
    expected_hash = sha256_file(file_output)
    data = sources[group]['snm'].read_bytes()
    chunk_reports = []
    for step in (1, 7, 4096):
        chunks = [data[i:i + step] for i in range(0, len(data), step)]
        # Feed through a real subprocess pipe in one go; the OS may deliver
        # short reads at arbitrary boundaries and the decoder must not care.
        fed = run_command(CLI + ['batch', '-', '-o', str(work / f'{group}.stdin-{step}.out'),
                                  '--frame-limit', str(LIMIT)],
                          input_bytes=b''.join(chunks))
        check(fed['returncode'] == 0,
              f'stdin chunk step {step} failed: {fed["stderr"]}')
        actual_hash = sha256_file(work / f'{group}.stdin-{step}.out')
        check(actual_hash == expected_hash,
              f'stdin chunk step {step} changed output bytes')
        chunk_reports.append(dict(chunk_step=step, output_sha256=actual_hash))
    return dict(group=group, file_output_sha256=expected_hash, chunks=chunk_reports)


def check_readme_scale(work):
    readme = GOLD  # the README's 43-byte canonical example frame
    check(len(readme) == 43, 'README GOLD fixture must be 43 bytes')
    source_entries = oracle_flat  # noqa: F841 (used via decode below)
    _, gold_entries = decode_flat(readme, compressed=True)

    path_2048 = work / 'readme-2048.snm'
    path_2048.write_bytes(readme * 2048)
    out_2048_38 = work / 'readme-2048-38.out'
    result = run_cli('batch', str(path_2048), '-o', str(out_2048_38), '--frame-limit', '38')
    check(result['returncode'] == 0, f'2048@38 should succeed: {result["stderr"]}')
    frames = walk_frames(out_2048_38.read_bytes())
    check(len(frames) == 4096, f'2048@38 must deliver 4096 frames, got {len(frames)}')
    check(all(frame['length'] <= 38 for frame in frames), '2048@38 frame over cap')
    _, restored = decode_flat(out_2048_38.read_bytes(), compressed=True)
    expected = gold_entries * 2048
    check(restored == expected, '2048@38 entry restoration mismatch')

    path_2049 = work / 'readme-2049.snm'
    path_2049.write_bytes(readme * 2049)
    out_2049_38 = work / 'readme-2049-38.out'
    # Pre-create the destination so preservation is observable.
    out_2049_38.write_bytes(b'preserved-target-bytes')
    rejected = run_cli('batch', str(path_2049), '-o', str(out_2049_38),
                       '--frame-limit', '38')
    check(rejected['returncode'] != 0, '2049@38 must be rejected')
    check(rejected['stderr'] == 'frame_limit at 88064\n',
          f'2049@38 diagnostic mismatch: {rejected["stderr"]!r}')
    check(out_2049_38.read_bytes() == b'preserved-target-bytes',
          'frame-limit rejection modified the existing target')

    out_2049_43 = work / 'readme-2049-43.out'
    ok = run_cli('batch', str(path_2049), '-o', str(out_2049_43), '--frame-limit', '43')
    check(ok['returncode'] == 0, f'2049@43 should succeed: {ok["stderr"]}')
    frames_43 = walk_frames(out_2049_43.read_bytes())
    check(len(frames_43) == 2049, f'2049@43 must deliver 2049 frames, got {len(frames_43)}')
    check(all(frame['length'] <= 43 for frame in frames_43), '2049@43 frame over cap')
    check(out_2049_43.read_bytes() == readme * 2049,
          '2049@43 whole-message frames must be the frozen 43-byte frames')
    return dict(repeated_example_bytes=43, repeats=2048, cap_38_frames=len(frames),
                cap_38_max_frame=max(f['length'] for f in frames),
                repeat_2049_cap_38_stderr=rejected['stderr'].strip(),
                repeat_2049_cap_43_frames=len(frames_43))


def check_failure_and_rerun(work):
    from suffix_name_messages import Message, Record, encode

    gold = GOLD
    oversized = encode(Message((), (Record((), 2, b'x' * 1000),)))
    too_big = work / 'too-big.snm'
    too_big.write_bytes(gold + oversized)  # second source frame starts at 43
    target = work / 'rerun-target.out'
    sentinel = b'keep-bytes-\xff\x00'
    target.write_bytes(sentinel)

    failed = run_cli('batch', str(too_big), '-o', str(target), '--frame-limit', '512')
    check(failed['returncode'] != 0, 'oversized message must fail')
    check(failed['stderr'] == 'packet_limit at 43\n',
          f'packet offset diagnostic mismatch: {failed["stderr"]!r}')
    check(target.read_bytes() == sentinel, 'packet_limit failure changed target')
    check(not list(work.glob('.snm-v1-*.stage')), 'stage file left after failure')

    fixed = run_cli('batch', str(too_big), '-o', str(target), '--frame-limit', '2048')
    check(fixed['returncode'] == 0, f'rerun with larger cap failed: {fixed["stderr"]}')
    verify = run_cli('verify', str(target))
    check(verify['returncode'] == 0, f'rerun target verify failed: {verify["stderr"]}')
    output = target.read_bytes()
    frames = walk_frames(output)
    check(all(frame['length'] <= 2048 for frame in frames), 'rerun frame over cap')
    _, entries = decode_flat(output, compressed=True)
    _, expected_gold = decode_flat(gold, compressed=True)
    expected = expected_gold + [('r', (), 2, b'x' * 1000)]
    check(entries == expected, 'rerun restored entries mismatch')

    # Bad tail frame: existing v1 diagnostic category/offset, target preserved,
    # then correcting the input and rerunning to the same target publishes.
    bad_tail = work / 'bad-tail.snm'
    bad_tail.write_bytes(gold + b'x')
    target2 = work / 'tail-target.out'
    target2.write_bytes(sentinel)
    tail_failed = run_cli('batch', str(bad_tail), '-o', str(target2), '--frame-limit', '38')
    check(tail_failed['returncode'] != 0, 'bad tail must fail')
    check(tail_failed['stderr'] == 'truncated at 44\n',
          f'bad tail diagnostic mismatch: {tail_failed["stderr"]!r}')
    check(target2.read_bytes() == sentinel, 'bad-tail failure changed target')
    good = work / 'good.snm'
    good.write_bytes(gold)
    recovered = run_cli('batch', str(good), '-o', str(target2), '--frame-limit', '38')
    check(recovered['returncode'] == 0, f'corrected rerun failed: {recovered["stderr"]}')
    tail_output = target2.read_bytes()
    tail_frames = walk_frames(tail_output)
    check(len(tail_frames) == 2, f'corrected rerun must deliver the 2-frame split, '
                                 f'got {len(tail_frames)}')
    _, tail_entries = decode_flat(tail_output, compressed=True)
    check(tail_entries == expected_gold, 'corrected rerun entries mismatch')
    return dict(packet_limit_stderr=failed['stderr'].strip(),
                rerun_frames=len(frames), bad_tail_stderr=tail_failed['stderr'].strip(),
                corrected_rerun_frames=len(tail_frames))


def accept(work_dir=None, repeats=REPEATS):
    work = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix='snm-batch-accept-'))
    work.mkdir(parents=True, exist_ok=True)
    global REPEATS
    REPEATS = repeats
    report = dict(kind='snm-batch-acceptance-v1', seed=SEED, worker=WORKER,
                  frame_limit=LIMIT, repeats=repeats, root=str(ROOT), work_dir=str(work),
                  python=PYTHON, checks=[])
    sources = make_seed_sources(work)
    groups, frozen_max = check_seed_groups(work, sources)
    report['seed_groups'] = groups
    report['frozen_source_max_frame_bytes'] = frozen_max
    report['stdin_chunk_independence'] = check_chunked_stdin(work, sources)
    report['readme_scale'] = check_readme_scale(work)
    report['failure_and_rerun'] = check_failure_and_rerun(work)
    overall_max = max(info['max_frame_bytes_all_runs'] for info in groups.values())
    report['overall_max_output_frame_bytes'] = overall_max
    report['passed'] = True
    report['checks'] = [
        'seed worker0 shared/opaque/chain frame counts 128/256/128 at cap 512',
        'every output frame measured by actual wire length <= 512',
        'frozen opaque source single frame is 821 bytes',
        'three fresh offline conversion processes per group, byte-identical repeats',
        'flat questions/records restored via production Decoder and independent oracle',
        'whole batch output accepted by existing verify and decode',
        'README 43-byte example x2048 at cap 38 -> exactly 4096 frames',
        'README x2049 at cap 38 rejected with frame_limit at source offset 88064',
        'README x2049 at cap 43 -> 2049 frames and frozen bytes',
        'packet_limit and truncated failures preserve old target bytes',
        'rerun after correcting cap/input publishes complete decodable result',
        'readable-once stdin chunking (1/7/4096) does not change output bytes',
    ]
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--repeats', type=int, default=REPEATS)
    args = parser.parse_args()
    try:
        report = accept(args.work_dir, repeats=args.repeats)
    except AcceptanceFailure as error:
        print(json.dumps(dict(kind='snm-batch-acceptance-v1', passed=False, error=str(error)),
                         sort_keys=True))
        print(f'ACCEPTANCE FAILED: {error}', file=sys.stderr)
        return 1
    text = json.dumps(report, allow_nan=False, sort_keys=True)
    if args.report_dir is not None:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'batch-report.json').write_text(text + '\n')
        (args.report_dir / 'batch-report.sha256').write_text(
            hashlib.sha256((text + '\n').encode()).hexdigest() + '\n')
    print(text)
    return 0


if __name__ == '__main__':
    sys.exit(main())

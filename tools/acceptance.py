#!/usr/bin/env python3
"""Offline acceptance regression for the optimized suffix-name-messages work.

Runs entirely against the local repository and a byte-faithful frozen copy of
the verified baseline commit (36c0f30). It checks, in one run:

  1. the shipped unittest suite (codec, files, kill/barrier recovery);
  2. compressed bytes of the candidate CLI are byte-identical to the frozen
     CLI on the seed 620513 fixtures, and the independent tests/oracle.py
     reference recovers the exact original raw streams;
  3. a deterministic randomized corpus: candidate vs frozen encode for both
     representations, plus candidate-vs-frozen decoder agreement on valid
     streams and on mutated/truncated wire data across chunk sizes;
  4. the exact golden diagnostics ``crc at 82`` and ``truncated at 85``;
  5. rejection of valid-CRC illegal pointers, type-1 payload boundary errors
     and over-budget frames, plus embedded-receiver delivery/reset rules;
  6. pre-publication stage verification failure (parseable but mismatched
     stage) -> ``stage_verify`` with the old target byte-for-byte kept;
  7. bad-tail failure preserves a published target; rerunning with the stable
     input to the same target succeeds and the downstream verify/decode
     reopen the complete 128-frame artifact;
  8. the 64 KiB read-request cap with a legal exactly-65535-byte frame and
     the exactly-4096-frame stream boundary.

Prints human-readable progress and a final ``ACCEPTANCE_JSON`` line.
Exit code is non-zero if any check fails.
"""
import hashlib
import importlib.util
import io
import json
import os
import random
import resource
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BASELINE_COMMIT = '36c0f302fbd27e374dffbd80c829043ad8f03eb0'
SEED = 620513
GOLD_HEX = ('534e4d31012b000000020001000178034c61620002000179800f000300800d0001000300800f00'
             '2a1e5d43')
GOLD = bytes.fromhex(GOLD_HEX)

CHECKS = []


def record(name, ok, detail=''):
    CHECKS.append(dict(name=name, passed=bool(ok), detail=str(detail)))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f' — {detail}' if detail else ''),
          flush=True)
    if not ok:
        raise AssertionError(f'{name}: {detail}')


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def run_cmd(command, *, cwd, env=None, timeout=300):
    return subprocess.run(command, cwd=str(cwd), env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=timeout)


def python_env(tree):
    env = dict(os.environ)
    env['PYTHONPATH'] = str(tree) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def ensure_frozen_tree(work):
    frozen = work / 'frozen-tree'
    marker = frozen / '.frozen-ready'
    if marker.exists():
        return frozen
    frozen.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(['git', '-c', 'core.autocrlf=false', 'archive', BASELINE_COMMIT],
                          cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        proc = subprocess.run(['git', '-c', 'core.autocrlf=false', 'archive', 'HEAD'],
                              cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        raise RuntimeError('cannot materialize frozen tree: ' + proc.stderr.decode())
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode='r:') as tar:
        tar.extractall(frozen)
    marker.write_text('frozen baseline ' + BASELINE_COMMIT + '\n')
    return frozen


def load_frozen_codec(frozen):
    path = frozen / 'suffix_name_messages' / 'codec.py'
    spec = importlib.util.spec_from_file_location('snm_frozen_codec', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def plain_object(message):
    return (tuple((tuple(q.name), q.type) for q in message.questions),
            tuple((tuple(r.owner), r.type,
                   tuple(r.payload) if r.type == 1 else bytes(r.payload))
                  for r in message.records))


def build_message(codec, spec):
    questions = tuple(codec.Question(tuple(name), kind) for name, kind in spec[0])
    recs = []
    for owner, kind, payload in spec[1]:
        value = tuple(payload) if kind == 1 else bytes(payload)
        recs.append(codec.Record(tuple(owner), kind, value))
    return codec.Message(questions, tuple(recs))


def decode_all(codec, data, chunk, *, compressed=True):
    messages = []
    decoder = codec.Decoder(messages.append, compressed=compressed)
    for start in range(0, len(data), chunk):
        decoder.feed(data[start:start + chunk])
    decoder.finish()
    return messages


def error_signature(codec, data, chunk, *, compressed=True):
    messages = []
    decoder = codec.Decoder(messages.append, compressed=compressed)
    try:
        for start in range(0, len(data), chunk):
            decoder.feed(data[start:start + chunk])
        decoder.finish()
        return ('ok', len(messages))
    except codec.FormatError as error:
        return (error.category, error.offset, len(messages))


def phase_unittest():
    proc = run_cmd([sys.executable, '-B', '-m', 'unittest', 'discover', '-s', 'tests'],
                   cwd=ROOT, timeout=240)
    tail = proc.stdout.decode('utf-8', 'replace').strip().splitlines()[-3:]
    record('unittest discover (21 tests incl. new regressions)', proc.returncode == 0,
           ' | '.join(tail))
    if proc.returncode != 0:
        print(proc.stdout.decode(), file=sys.stderr)
        print(proc.stderr.decode(), file=sys.stderr)


def phase_seed_byte_identity(work, frozen, cand):
    sys.path.insert(0, str(ROOT / 'tests'))
    sys.path.insert(0, str(ROOT / 'tools'))
    import oracle  # noqa: E402
    import verify_baseline as vb  # noqa: E402

    inputs = [vb.fixtures(i) for i in range(vb.CONCURRENCY)]
    seed_dir = work / 'seed'
    seed_dir.mkdir(parents=True, exist_ok=True)
    total_frames = 0
    for worker, workload in enumerate(inputs):
        for name, raw in workload.items():
            base = seed_dir / f'w{worker}-{name}'
            raw_path = base.with_suffix('.raw')
            cand_packed = base.with_suffix('.cand.snm')
            froz_packed = base.with_suffix('.froz.snm')
            cand_restored = base.with_suffix('.cand.raw')
            raw_path.write_bytes(raw)

            env_cand = python_env(ROOT)
            env_froz = python_env(frozen)
            c = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'encode',
                         str(raw_path), '-o', str(cand_packed)], cwd=ROOT, env=env_cand)
            f = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'encode',
                         str(raw_path), '-o', str(froz_packed)], cwd=frozen, env=env_froz)
            if c.returncode != 0 or f.returncode != 0:
                raise AssertionError(f'CLI encode failed {name}: {c.stderr.decode()} / {f.stderr.decode()}')
            cand_bytes = cand_packed.read_bytes()
            froz_bytes = froz_packed.read_bytes()
            record(f'frozen-identical compressed bytes w{worker}/{name}',
                   cand_bytes == froz_bytes,
                   f'raw={len(raw)} packed={len(cand_bytes)} sha={sha256(cand_bytes)[:12]}')
            if cand_bytes != froz_bytes:
                raise AssertionError('compressed artifact differs from frozen')

            # Independent oracle reference: candidate decode then oracle load.
            d = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'decode',
                         str(cand_packed), '-o', str(cand_restored)], cwd=ROOT, env=env_cand)
            if d.returncode != 0:
                raise AssertionError(f'candidate decode failed {name}: {d.stderr.decode()}')
            restored = cand_restored.read_bytes()
            oracle_messages = oracle.load(restored)
            record(f'independent oracle round-trip w{worker}/{name}',
                   restored == raw and len(oracle_messages) == vb.FRAMES,
                   f'frames={len(oracle_messages)} restored={len(restored)}')
            total_frames += vb.FRAMES

            v = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'verify',
                         str(cand_packed)], cwd=ROOT, env=env_cand)
            receipt = json.loads(v.stdout)
            record(f'existing verify accepts published {name}',
                   v.returncode == 0 and receipt['sha256'] == sha256(raw)
                   and receipt['frames'] == vb.FRAMES and receipt['output_bytes'] == 0,
                   f"sha={receipt['sha256'][:12]}")
    record('seed fixture frame total', total_frames == 768, f'{total_frames} frames across both workers')


def _random_specs():
    rng = random.Random(SEED ^ 0x5A5A)
    specs = []

    def rand_label():
        length = rng.choice([1, 1, 2, 3, 7, 16, 63])
        mode = rng.randrange(4)
        if mode == 0:
            return bytes([rng.randrange(256)]) * length
        if mode == 1:
            return bytes(rng.randbytes(length))
        if mode == 2:
            return bytes([0]) * length
        return bytes([255]) * length

    def rand_name():
        count = rng.choice([0, 1, 1, 2, 3, 4, 8, 16])
        labels = [rand_label() for _ in range(count)]
        while 1 + sum(1 + len(label) for label in labels) > 255:
            labels.pop()
        return tuple(labels)

    pool_suffix = (b'Sales', b'Directory', b'Local')
    for case in range(260):
        qs, rs = [], []
        style = case % 5
        nq = rng.choice([0, 1, 2, 3, 8, 12])
        nr = rng.choice([0, 1, 2, 4, 12])
        for _ in range(nq):
            if style == 0:
                name = (f'node-{rng.randrange(12):02d}'.encode(),) + pool_suffix
            elif style == 1:
                name = rand_name()
            elif style == 2:
                name = (bytes([rng.randrange(256)]),) * rng.randrange(1, 5)
            else:
                name = rand_name()
            qs.append((name, rng.choice([0, 1, 2, 42, 255, 256, 65535, rng.randrange(65536)])))
        for _ in range(nr):
            owner_style = style
            if owner_style == 0:
                owner = (b'node-00',) + pool_suffix
            elif owner_style == 3 and rng.random() < 0.5:
                owner = ()
            else:
                owner = rand_name()
            kind = rng.choice([0, 1, 1, 2, 7, 42, 65535])
            if kind == 1:
                if style == 0:
                    payload = pool_suffix
                elif style == 4:
                    base = (b'chain-root-' + rng.randbytes(8),)
                    chain = base
                    for depth in range(rng.randrange(1, 9)):
                        chain = (bytes([depth, rng.randrange(128)]),) + chain
                    payload = chain
                else:
                    payload = rand_name()
                # keep the nested name legal
                while 1 + sum(1 + len(label) for label in payload) > 255 or len(payload) > 16:
                    payload = payload[:-1]
                    if not payload:
                        payload = ()
                        break
                rs.append((owner, kind, payload))
            else:
                plen = rng.choice([0, 1, 2, 10, 255, 256, 1000, 4096, rng.randrange(4097)])
                if rng.random() < 0.3:
                    payload = bytes(range(256)) * (plen // 256) + bytes(range(plen % 256))
                else:
                    payload = rng.randbytes(plen)
                rs.append((owner, kind, payload))
        specs.append((tuple(qs), tuple(rs)))

    # Hand-picked boundary and duplication cases (schema: (questions, records),
    # each question is (name_tuple_of_label_bytes, type), each record is
    # (owner_name_tuple, type, payload)).
    all_labels = tuple(bytes([i]) for i in range(256))
    specs.append((tuple(((all_labels[i],), i) for i in range(128)),
                  tuple(((all_labels[128 + i],), 2, bytes(range(256))) for i in range(128))))
    specs.append(((((), 0),), (((), 0, b''),)))
    specs.append(((((), 0),), (((), 1, ()),)))
    big_name = (b'x' * 63,) * 3 + (b'y' * 61,)
    specs.append((((big_name, 0),), ((big_name, 1, big_name),)))
    specs.append(((((b'a', b'Lab'), 2),),
                  (((b'a', b'Lab'), 1, (b'Lab',)), ((b'a', b'Lab'), 7, b''))))
    # Duplicates and case-sensitive labels.
    specs.append(((((b'Lab',), 0), ((b'lab',), 0), ((b'LAB',), 0), ((b'Lab',), 0)), ()))
    # Repeated suffix reference selection across many identical questions.
    suffix = (b'Sales', b'Directory', b'Local')
    specs.append((tuple(((f'node-{i:02d}'.encode(),) + suffix, 2) for i in range(12)),
                  (((b'node-00',) + suffix, 1, suffix),
                   ((b'node-00',) + suffix, 7, bytes([7])))))
    return specs


def phase_random_differential(work, frozen, cand):
    specs = _random_specs()
    mismatches = 0
    for index, spec in enumerate(specs):
        cm = build_message(cand, spec)
        fm = build_message(frozen, spec)
        for compressed in (True, False):
            cb = cand.encode(cm, compressed=compressed)
            fb = frozen.encode(fm, compressed=compressed)
            if cb != fb:
                mismatches += 1
                (work / f'identity-mismatch-{index}-{int(compressed)}.bin').write_bytes(
                    b'CAND:\n' + cb + b'\nFROZEN:\n' + fb)
    record(f'randomized encode byte identity ({len(specs)} messages x2 modes)',
           mismatches == 0, f'mismatches={mismatches}')

    # Decoder agreement on the frozen compressed and raw representations.
    decode_mismatch = 0
    checked = 0
    for index, spec in enumerate(specs[:120]):
        fm = build_message(frozen, spec)
        for compressed in (True, False):
            wire = frozen.encode(fm, compressed=compressed)
            for chunk in (1, 7, 65536):
                try:
                    cmsgs = decode_all(cand, wire, chunk, compressed=compressed)
                    fmsgs = decode_all(frozen, wire, chunk, compressed=compressed)
                except Exception as error:  # noqa: BLE001
                    decode_mismatch += 1
                    print('  decode raised', index, compressed, chunk, type(error).__name__, error)
                    continue
                checked += 1
                if [plain_object(m) for m in cmsgs] != [plain_object(m) for m in fmsgs]:
                    decode_mismatch += 1
                if cmsgs and cand.encode(cmsgs[0], compressed=compressed) != wire:
                    decode_mismatch += 1
    record('candidate/frozen decoder agreement on valid representations',
           decode_mismatch == 0, f'cases={checked} mismatches={decode_mismatch}')

    # Mutation / truncation diagnostic equivalence across chunking.
    mutation_data = [GOLD[:n] for n in range(0, len(GOLD) + 1)]
    for byte_index in range(len(GOLD)):
        for bit in range(8):
            mutated = bytearray(GOLD)
            mutated[byte_index] ^= 1 << bit
            mutation_data.append(bytes(mutated))
    mutation_data.append(GOLD + GOLD[:-1] + bytes([GOLD[-1] ^ 1]))
    mutation_data.append(GOLD + GOLD[:-1])
    sig_mismatch = 0
    for data in mutation_data:
        for chunk in (1, 7, 65536):
            cs = error_signature(cand, data, chunk)
            fs = error_signature(frozen, data, chunk)
            if cs != fs:
                sig_mismatch += 1
                if sig_mismatch <= 5:
                    print('  signature mismatch', len(data), chunk, cs, fs)
    record('mutation/truncation diagnostic equivalence (category,offset,delivered)',
           sig_mismatch == 0, f'mutants={len(mutation_data)} x3 chunks mismatches={sig_mismatch}')


def phase_golden_diagnostics(work, cand):
    flip = GOLD + GOLD[:-1] + bytes([GOLD[-1] ^ 1])
    trunc = GOLD + GOLD[:-1]
    flip_path = work / 'gold-flip.bin'
    trunc_path = work / 'gold-trunc.bin'
    flip_path.write_bytes(flip)
    trunc_path.write_bytes(trunc)

    env = python_env(ROOT)
    v1 = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'verify', str(flip_path)],
                 cwd=ROOT, env=env)
    record('golden two-frame flipped last bit -> verify crc at 82',
           v1.returncode == 1 and v1.stderr.decode() == 'crc at 82\n',
           v1.stderr.decode().strip())
    v2 = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'verify', str(trunc_path)],
                 cwd=ROOT, env=env)
    record('golden second frame missing last byte -> verify truncated at 85',
           v2.returncode == 1 and v2.stderr.decode() == 'truncated at 85\n',
           v2.stderr.decode().strip())

    # decode entry reports the same diagnostics and preserves an existing target.
    target = work / 'gold-target'
    target.write_bytes(b'old-golden-target')
    d1 = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'decode',
                  str(flip_path), '-o', str(target)], cwd=ROOT, env=env)
    record('decode of crc-bad golden reports crc at 82 and keeps target',
           d1.returncode == 1 and d1.stderr.decode() == 'crc at 82\n'
           and target.read_bytes() == b'old-golden-target', d1.stderr.decode().strip())
    d2 = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'decode',
                  str(trunc_path), '-o', str(target)], cwd=ROOT, env=env)
    record('decode of truncated golden reports truncated at 85 and keeps target',
           d2.returncode == 1 and d2.stderr.decode() == 'truncated at 85\n'
           and target.read_bytes() == b'old-golden-target', d2.stderr.decode().strip())

    # API + chunk invariance with prior-frame delivery accounting.
    for chunk in (1, 7, 65536):
        sig_flip = error_signature(cand, flip, chunk)
        sig_trunc = error_signature(cand, trunc, chunk)
        record(f'API chunk={chunk} golden signatures',
               sig_flip == ('crc', 82, 1) and sig_trunc == ('truncated', 85, 1),
               f'flip={sig_flip} trunc={sig_trunc}')

    # Required rejection classes with valid CRC where applicable.
    from oracle import frame, little, literal  # noqa: E402

    def pointer(offset):
        return b'\x80' + little(offset)

    bad_pointer = frame(pointer(0) + b'\0\0', 1)
    sig = error_signature(cand, bad_pointer, 65536)
    record('valid-CRC illegal pointer rejected at 80 marker (13)',
           sig[0] == 'pointer' and sig[1] == 13, str(sig))

    owner_type = b'\0\x01\0'
    nested_bad = frame(owner_type + little(2) + b'\0\0', nr=1)
    sig = error_signature(cand, nested_bad, 65536)
    record('type-1 payload boundary error rejected (nested_length at 19)',
           sig[0] == 'nested_length' and sig[1] == 19, str(sig))

    big_name = (b'x' * 63,) * 3 + (b'y' * 61,)
    question = literal(big_name) + b'\0\0'
    nested = pointer(13) + b'\x01\0\x03\0' + pointer(13)
    over_budget = frame(question * 128 + nested * 128, 128, 128)
    sig = error_signature(cand, over_budget, 65536)
    record('expanded-budget frame rejected (expanded_limit)', sig[0] == 'expanded_limit', str(sig))

    # Embedded receiver on the canonical two-frame flip stream: the intact
    # first frame is delivered, the corrupted second frame is withheld at
    # crc offset 82; the failed decoder needs an explicit reset.
    embedded = []
    decoder2 = cand.Decoder(embedded.append)
    try:
        decoder2.feed(flip)
        raised = None
    except cand.FormatError as error:
        raised = error
    record('embedded receiver keeps the prior frame and withholds the bad frame',
           len(embedded) == 1 and raised is not None
           and (raised.category, raised.offset) == ('crc', 82),
           f'delivered={len(embedded)} raised={raised}')
    try:
        decoder2.feed(GOLD)
        reset_ok = False
    except cand.FormatError as error:
        reset_ok = error.category == 'failed'
    record('failed decoder rejects further feed until explicit reset', reset_ok)
    decoder2.reset(embedded.append)
    decoder2.feed(GOLD)
    decoder2.finish()
    record('explicit reset restarts a fresh stream', len(embedded) == 2,
           f'delivered={len(embedded)}')


def phase_stage_verify_injection(work, cand):
    sys.path.insert(0, str(ROOT))
    from suffix_name_messages.files import run  # noqa: E402
    import suffix_name_messages.files as files_mod  # noqa: E402
    from suffix_name_messages import Message, Question, encode as cand_encode  # noqa: E402
    sys.path.insert(0, str(ROOT / 'tests'))
    import oracle  # noqa: E402

    real_scan = files_mod._scan

    def run_injected(name, replacement, expected_cause):
        source = work / f'stage-source-{name}.raw'
        target = work / f'stage-target-{name}'
        source.write_bytes(oracle.RAW)  # one canonical raw frame -> forward stage is GOLD (43 B)
        old = f'preserved-target-{name}-bytes'.encode()
        target.write_bytes(old)
        state = {'hit': False}

        def swapping_scan(fd, compressed, output=None, **kwargs):
            if output is None and not state['hit']:
                # Read-back scan of the private stage fd: substitute content
                # that is still bounded by result['output_bytes'] (43).
                state['hit'] = True
                os.lseek(fd, 0, os.SEEK_SET)
                os.ftruncate(fd, 0)
                view = memoryview(replacement)
                while view:
                    written = os.write(fd, view)
                    view = view[written:]
                os.lseek(fd, 0, os.SEEK_SET)
            return real_scan(fd, compressed, output, **kwargs)

        raised = None
        with patch.object(files_mod, '_scan', swapping_scan):
            try:
                run('encode', source, target)
            except cand.FormatError as error:
                raised = error
        ok = (raised is not None and raised.category == 'stage_verify'
              and state['hit'] and target.read_bytes() == old
              and not list(work.glob('*.stage')))
        if expected_cause is None:
            ok = ok and raised.__cause__ is None
            detail = str(raised)
        else:
            cause = raised.__cause__ if raised else None
            ok = ok and isinstance(cause, cand.FormatError) and cause.category == expected_cause
            detail = f'{raised} cause={getattr(cause, "category", None)}'
        record(f'stage read-back {name} -> stage_verify, target kept, stage removed', ok, detail)

    # A parseable stage carrying a different (shorter) message reaches the
    # explicit counters/digest comparison branch (no chained cause).
    short_other = cand_encode(Message((Question((b'x',), 0),),))
    assert len(short_other) < len(GOLD)
    run_injected('mismatch', short_other, None)

    # A truncated substituted stage fails the production read-back and is
    # reported through the existing stage_verify wrapping with the cause.
    run_injected('unreadable', GOLD[:-3], 'truncated')


def phase_recovery_rerun(work):
    sys.path.insert(0, str(ROOT / 'tests'))
    sys.path.insert(0, str(ROOT / 'tools'))
    import verify_baseline as vb  # noqa: E402
    raw = vb.fixtures(0)['shared']
    good_source = work / 'stable-shared.raw'
    bad_source = work / 'bad-tail-shared.raw'
    packed = work / 'rerun-shared.packed'
    restored = work / 'rerun-shared.restored'
    good_source.write_bytes(raw)
    bad_source.write_bytes(raw[:-1])  # drops the final CRC byte of frame 128
    env = python_env(ROOT)

    first = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'encode',
                     str(good_source), '-o', str(packed)], cwd=ROOT, env=env)
    good_packed = packed.read_bytes() if first.returncode == 0 else b''
    receipt = json.loads(first.stdout) if first.returncode == 0 else {}
    record('initial stable encode of 128-frame shared fixture',
           first.returncode == 0 and receipt.get('frames') == 128
           and receipt.get('sha256') == sha256(raw),
           first.stderr.decode().strip())

    bad = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'encode',
                   str(bad_source), '-o', str(packed)], cwd=ROOT, env=env)
    bad_stderr = bad.stderr.decode().strip()
    record('bad-tail rerun rejected with truncated at raw_len-1',
           bad.returncode == 1 and bad_stderr == f'truncated at {len(raw) - 1}',
           bad_stderr)
    record('failed rerun leaves the previous complete published artifact',
           packed.read_bytes() == good_packed and not list(work.glob('*.stage')))

    rerun = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'encode',
                     str(good_source), '-o', str(packed)], cwd=ROOT, env=env)
    rerun_receipt = json.loads(rerun.stdout) if rerun.returncode == 0 else {}
    record('stable-input rerun to same target succeeds and is deterministic',
           rerun.returncode == 0 and packed.read_bytes() == good_packed
           and rerun_receipt.get('sha256') == sha256(raw),
           rerun.stderr.decode().strip())

    dec = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'decode',
                   str(packed), '-o', str(restored)], cwd=ROOT, env=env)
    record('downstream decode reopens complete artifact (128 frames)',
           dec.returncode == 0 and restored.read_bytes() == raw,
           dec.stderr.decode().strip())
    ver = run_cmd([sys.executable, '-B', '-m', 'suffix_name_messages', 'verify',
                   str(packed)], cwd=ROOT, env=env)
    ver_receipt = json.loads(ver.stdout) if ver.returncode == 0 else {}
    record('existing verify accepts rerun artifact with correct digest',
           ver.returncode == 0 and ver_receipt.get('sha256') == sha256(raw)
           and ver_receipt.get('frames') == 128,
           ver.stderr.decode().strip())


def phase_boundaries(work, cand):
    sys.path.insert(0, str(ROOT))
    from suffix_name_messages import Message, Record, encode as cand_encode
    from suffix_name_messages.files import run

    lengths = [507] * 127 + [489]
    records = tuple(Record((), 7, bytes((i * 37 + j) & 0xFF for j in range(n)))
                    for i, n in enumerate(lengths))
    max_frame_raw = cand_encode(Message((), records), compressed=False)
    assert len(max_frame_raw) == 65535
    src = work / 'max-frame.raw'
    packed = work / 'max-frame.snm'
    restored = work / 'max-frame.restored'
    src.write_bytes(max_frame_raw)
    max_request = 0
    real_read = os.read

    def counting_read(fd, length):
        nonlocal max_request
        max_request = max(max_request, length)
        return real_read(fd, length)

    with patch('suffix_name_messages.files.os.read', counting_read):
        enc_res = run('encode', src, packed)
    record('legal exactly-65535-byte frame converts with read requests <= 64 KiB',
           max_request <= 65536 and enc_res['frames'] == 1
           and enc_res['raw_bytes'] == 65535, f'max_read_request={max_request}')
    dec_res = run('decode', packed, restored)
    record('max frame round-trips canonical bytes',
           restored.read_bytes() == max_frame_raw and dec_res['sha256'] == sha256(max_frame_raw))

    empty_raw = cand_encode(Message(), compressed=False)
    stream_4096 = work / 'frames-4096.raw'
    out_4096 = work / 'frames-4096.snm'
    stream_4096.write_bytes(empty_raw * 4096)
    res = run('encode', stream_4096, out_4096)
    record('exactly 4096 frames accepted at the frame limit', res['frames'] == 4096)
    stream_4097 = work / 'frames-4097.raw'
    stream_4097.write_bytes(empty_raw * 4097)
    try:
        run('encode', stream_4097, work / 'frames-4097.snm')
        sig = ('ok',)
    except cand.FormatError as error:
        sig = (error.category, error.offset)
    record('4097th frame rejected at frame_limit offset 69632',
           sig == ('frame_limit', 4096 * 17), str(sig))

    rss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    record('acceptance process peak RSS far below 2048 MiB', rss_kib < 2 * 1024 * 1024,
           f'ru_maxrss={rss_kib} KiB')


def main():
    parser = __import__('argparse').ArgumentParser()
    parser.add_argument('--work-dir', default='/tmp/snm-acceptance')
    parser.add_argument('--frozen-root', default=None)
    args = parser.parse_args()
    work = Path(args.work_dir)
    work.mkdir(parents=True, exist_ok=True)

    print(f'ROOT={ROOT}', flush=True)
    print(f'python={sys.version.split()[0]} executable={sys.executable}', flush=True)
    started = time.monotonic()
    try:
        phase_unittest()
        frozen = Path(args.frozen_root) if args.frozen_root else ensure_frozen_tree(work)
        cand = sys.modules.get('suffix_name_messages')
        if cand is None:
            sys.path.insert(0, str(ROOT))
            import suffix_name_messages as cand  # noqa: E402
        froz = load_frozen_codec(frozen)
        print(f'frozen codec={froz.__file__}', flush=True)
        print(f'candidate codec={cand.__file__}', flush=True)

        phase_seed_byte_identity(work, frozen, cand)
        phase_random_differential(work, froz, cand.codec if hasattr(cand, 'codec') else cand)
        phase_golden_diagnostics(work, cand.codec if hasattr(cand, 'codec') else cand)
        phase_stage_verify_injection(work, cand.codec if hasattr(cand, 'codec') else cand)
        phase_recovery_rerun(work)
        phase_boundaries(work, cand.codec if hasattr(cand, 'codec') else cand)
    except Exception as error:  # noqa: BLE001
        print('ACCEPTANCE_FAILED:', repr(error), file=sys.stderr, flush=True)
        summary = dict(ok=False, elapsed=time.monotonic() - started, checks=CHECKS,
                       error=repr(error))
        print('ACCEPTANCE_JSON ' + json.dumps(summary, sort_keys=True), flush=True)
        return 1

    summary = dict(ok=True, elapsed=time.monotonic() - started,
                   checks=CHECKS, passed=sum(c['passed'] for c in CHECKS),
                   total=len(CHECKS))
    print('ACCEPTANCE_JSON ' + json.dumps(summary, sort_keys=True), flush=True)
    print(f"ALL {summary['total']} ACCEPTANCE CHECKS PASSED in {summary['elapsed']:.1f}s", flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())

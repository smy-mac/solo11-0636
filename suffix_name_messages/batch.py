"""Minimum-frame batch delivery for v1 SNM1 message streams.

Each source message is partitioned independently into contiguous runs of its
atomic entries (all questions first, then all records; a record and its payload
are one atomic entry).  Every run is re-encoded as a standalone canonical
compressed SNM1 frame whose actual wire length (header and CRC included) is at
most the caller supplied cap.

For every source message the partition uses the fewest possible frames.  When
several minimum-frame partitions exist the planner deterministically prefers
the lexicographically longest leading segments (fullest possible early frames);
the result is a pure function of the decoded message and the cap, so read
chunking cannot influence it.
"""
import hashlib
import os
import select
import time

from .codec import (BLOCK, FRAMES, STREAM, CanonicalFrameBuilder, Decoder,
                     FormatError, Message, _preflight, encode)

MIN_FRAME_LIMIT = 17
MAX_FRAME_LIMIT = 65535


def valid_limit(limit):
    # ``type(...) is int`` rejects bool (a bool is an int subclass).
    return type(limit) is int and MIN_FRAME_LIMIT <= limit <= MAX_FRAME_LIMIT


def flatten_entries(message):
    """Atomic entries of one source message in delivery order."""
    entries = []
    for question in message.questions:
        entries.append(('q', question))
    for record in message.records:
        entries.append(('r', record))
    return entries


def segment_message(entries, start, end):
    """Build the Message represented by flat entry slice ``[start, end)``."""
    questions = tuple(entry[1] for entry in entries[start:end] if entry[0] == 'q')
    records = tuple(entry[1] for entry in entries[start:end] if entry[0] == 'r')
    return Message(questions, records)


def plan_segments(message, limit):
    """Plan the bounded canonical partition of one source message.

    Returns a list of ``(segment_message, wire_bytes)`` in delivery order, or
    ``None`` when no partition can satisfy the cap (an atomic entry alone is
    too large).  An empty source message yields the single 17-byte empty frame.
    """
    if not valid_limit(limit):
        raise ValueError(f'frame limit must be an integer in [{MIN_FRAME_LIMIT}, '
                         f'{MAX_FRAME_LIMIT}]')
    _preflight(message)
    entries = flatten_entries(message)
    count = len(entries)
    if count == 0:
        empty = Message()
        return [(empty, encode(empty))]

    # fit[start][end] is True iff the standalone canonical frame for the
    # contiguous slice [start, end) is within the cap.  Extending a segment
    # appends at least three wire bytes, so feasibility is monotone in ``end``.
    fit = [[False] * (count + 1) for _ in range(count + 1)]
    for start in range(count):
        builder = CanonicalFrameBuilder(compressed=True)
        for end in range(start + 1, count + 1):
            kind, obj = entries[end - 1]
            if kind == 'q':
                builder.add_question(obj)
            else:
                builder.add_record(obj)
            if builder.wire_length > limit:
                break
            fit[start][end] = True

    # suffix[start] = minimum number of frames covering entries [start, count).
    infinity = count + 1
    suffix = [infinity] * (count + 1)
    suffix[count] = 0
    for start in range(count - 1, -1, -1):
        best = infinity
        row = fit[start]
        for end in range(start + 1, count + 1):
            if row[end]:
                candidate = 1 + suffix[end]
                if candidate < best:
                    best = candidate
        suffix[start] = best

    if suffix[0] == infinity:
        return None

    # Reconstruct the lexicographically longest-segment optimum: at each
    # boundary pick the largest end that still admits an optimal suffix.
    bounds = []
    start = 0
    while start < count:
        chosen = -1
        for end in range(count, start, -1):
            if fit[start][end] and 1 + suffix[end] == suffix[start]:
                chosen = end
                break
        if chosen < 0:  # pragma: no cover - DP invariant
            raise RuntimeError('batch partition planning invariant failed')
        bounds.append((start, chosen))
        start = chosen

    planned = []
    for start, end in bounds:
        segment = segment_message(entries, start, end)
        planned.append((segment, encode(segment)))
    return planned


def plan_frames(message, limit):
    """Convenience wrapper returning just the canonical output frame bytes."""
    planned = plan_segments(message, limit)
    if planned is None:
        return None
    return [wire for _, wire in planned]


def write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('write made no progress')
        view = view[written:]


def digest_entries(digest, message):
    """Feed the segmentation-independent atomic-entry fingerprint.

    Each atomic question/record is wrapped in its own deterministic literal
    (SNR1) frame; equal ordered entry sequences hash equally no matter how
    the entries were grouped into batch frames.  Returns the number of bytes
    fed to the digest.
    """
    total = 0
    for question in message.questions:
        raw = encode(Message((question,), ()), compressed=False)
        digest.update(raw)
        total += len(raw)
    for record in message.records:
        raw = encode(Message((), (record,)), compressed=False)
        digest.update(raw)
        total += len(raw)
    return total


def scan_batch(fd, limit, output=None, *, deadline=None, source_size=None):
    """Decode an SNM1 source stream and write its bounded batch frames.

    Mirrors the bounded read loop and diagnostic mapping of
    :func:`suffix_name_messages.files._scan`, but every source message is
    expanded into its planned segment frames.  The returned mapping uses
    ``frames`` for the number of OUTPUT frames (the staged stream) and adds
    source/entry fingerprints used by the publication readback.
    """
    if not valid_limit(limit):
        raise ValueError(f'frame limit must be an integer in [{MIN_FRAME_LIMIT}, '
                         f'{MAX_FRAME_LIMIT}]')
    source_digest = hashlib.sha256()
    entry_digest = hashlib.sha256()
    entry_bytes = 0
    output_bytes = 0
    output_frames = 0
    output_expanded = 0
    max_frame_bytes = 0
    source_messages = 0
    decoder = None

    def receive(message):
        nonlocal entry_bytes, output_bytes, output_frames, output_expanded
        nonlocal max_frame_bytes, source_messages
        # The decoder still holds the just-completed source frame in its buffer.
        source_start = decoder.offset - len(decoder._buffer)
        source_digest.update(encode(message, compressed=False))
        entry_bytes += digest_entries(entry_digest, message)
        source_messages += 1

        planned = plan_segments(message, limit)
        if planned is None:
            raise FormatError('packet_limit', source_start)

        for segment_message, frame in planned:
            if output_frames >= FRAMES:
                raise FormatError('frame_limit', source_start)
            if output_bytes + len(frame) > STREAM:
                raise FormatError('output_limit', source_start)
            expanded = len(encode(segment_message, compressed=False))
            if output_expanded + expanded > STREAM:
                raise FormatError('expanded_stream_limit', source_start)
            if output is not None:
                write_all(output, frame)
            output_frames += 1
            output_bytes += len(frame)
            output_expanded += expanded
            if len(frame) > max_frame_bytes:
                max_frame_bytes = len(frame)

    decoder = Decoder(receive, compressed=True)
    try:
        while True:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    raise FormatError('input_timeout', decoder.offset)
            # One extra byte checks the physical end when a size budget is known.
            remaining_bytes = STREAM - decoder.offset
            if source_size is not None:
                remaining_bytes = min(remaining_bytes, max(0, source_size - decoder.offset))
            data = os.read(fd, min(BLOCK, remaining_bytes + 1))
            if not data:
                break
            if source_size is not None and decoder.offset + len(data) > source_size:
                raise FormatError('input_changed', source_size)
            decoder.feed(data)
        decoder.finish()
    except FormatError as error:
        if error.category == 'receiver' and isinstance(error.__cause__, FormatError):
            raise error.__cause__ from None
        if error.category == 'receiver' and isinstance(error.__cause__, OSError):
            raise FormatError('output_io', error.offset) from error.__cause__
        raise
    except OSError as error:
        raise FormatError('input_io', decoder.offset) from error

    return dict(frames=output_frames, source_frames=source_messages,
                input_bytes=decoder.offset, output_bytes=output_bytes,
                raw_bytes=decoder.expanded, sha256=source_digest.hexdigest(),
                entry_bytes=entry_bytes, entry_sha256=entry_digest.hexdigest(),
                max_frame_bytes=max_frame_bytes, limit=limit)


def verify_batch_stage(fd, *, source_size):
    """Read back a staged batch output with the production SNM1 decoder.

    Returns the output frame count, consumed bytes and the segmentation
    independent entry fingerprint for comparison with :func:`scan_batch`.
    """
    messages = []
    decoder = Decoder(messages.append, compressed=True)
    entry_digest = hashlib.sha256()
    entry_bytes = 0
    while True:
        remaining_bytes = min(STREAM - decoder.offset, max(0, source_size - decoder.offset))
        data = os.read(fd, min(BLOCK, remaining_bytes + 1))
        if not data:
            break
        if decoder.offset + len(data) > source_size:
            raise FormatError('input_changed', source_size)
        decoder.feed(data)
    decoder.finish()
    for message in messages:
        entry_bytes += digest_entries(entry_digest, message)
    return dict(frames=decoder.frames, input_bytes=decoder.offset,
                entry_bytes=entry_bytes, entry_sha256=entry_digest.hexdigest())

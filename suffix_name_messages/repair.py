"""Sealed repair material and bounded local frame recovery for SNM1 streams.

Repair material is derived from a fully validated, byte-stable v1 stream.  It
is self contained, so another process can use it without any state from the
process that created it.  Recovery never rewrites the damaged input; it returns
replacement frames for the caller to write back.

Frames are assigned to rows by ``index % stride``.  Each row stores the XOR of
its members (zero padded to the longest member), so one missing frame per row
is rebuilt from the row parity and the surviving members.  Because adjacent
indices always fall in different rows, one frame or a pair of adjacent frames
needs at most the survivors of two rows.  Every frame is committed to by its
own SHA-256 digest; survivors are checked against those digests before use, so
a same-length, CRC-correct substitution of a frame used for reconstruction is
detected.  The whole material is sealed with a trailing SHA-256 digest, so
truncation or any corruption anywhere rejects the request before an item is
returned.
"""
from typing import NamedTuple
import hashlib
import os
import stat
import struct
import tempfile

from .codec import BLOCK, FRAME, FRAMES, STREAM, Decoder, FormatError

__all__ = ['Replacement', 'create_repair', 'build_repair', 'restore_frames', 'recover_frames']

_MAGIC = b'SNP1'
_VERSION = 1
_TARGET_ROW = 6
_HEADER = struct.Struct('<4sBBHIH')
_ENTRY = struct.Struct('<IH32s')
_TRAILER = 32
_SHA = hashlib.sha256


class Replacement(NamedTuple):
    """One original frame and the zero-based archive offset it belongs to."""
    offset: int
    frame: bytes


def _stride(count):
    """Rows of roughly six members, at least two rows whenever possible."""
    if count <= 1:
        return 1
    return min(count, max(2, (count + _TARGET_ROW - 1) // _TARGET_ROW))


def _rows(count, stride):
    for row in range(stride):
        yield row, tuple(range(row, count, stride))


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _pread_exact(fd, offset, size):
    parts = []
    while size:
        data = os.pread(fd, size, offset)
        if not data:
            raise FormatError('archive_size', offset)
        parts.append(data)
        offset += len(data)
        size -= len(data)
    return b''.join(parts)


def _read_exact(fd, size):
    parts = []
    while size:
        data = os.read(fd, size)
        if not data:
            raise FormatError('repair_material', 0)
        parts.append(data)
        size -= len(data)
    return b''.join(parts)


def _scan(fd, info):
    """Validate the complete stream, returning (offset, length, digest) entries."""
    frames = []
    previous = 0

    def receive(_message):
        nonlocal previous
        end = decoder.offset
        length = end - previous
        if not 17 <= length <= FRAME:
            raise FormatError('archive_size', previous)
        frames.append((previous, length, _SHA(_pread_exact(fd, previous, length)).digest()))
        previous = end

    decoder = Decoder(receive, compressed=True)
    while True:
        data = os.read(fd, BLOCK)
        if not data:
            break
        decoder.feed(data)
    decoder.finish()
    if _fingerprint(info) != _fingerprint(os.fstat(fd)):
        raise FormatError('input_changed', decoder.offset)
    return frames


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('write made no progress')
        view = view[written:]


def _emit_repair(source, output, info, frames):
    """Stream self-contained repair material, returning its size and digest."""
    count = len(frames)
    stride = _stride(count)
    archive_size = sum(length for _, length, _ in frames)
    digest = _SHA()
    size = 0

    def emit(data):
        nonlocal size
        _write_all(output, data)
        digest.update(data)
        size += len(data)

    emit(_HEADER.pack(_MAGIC, _VERSION, 0, stride, archive_size, count))
    for offset, length, frame_digest in frames:
        emit(_ENTRY.pack(offset, length, frame_digest))
    for _row, members in _rows(count, stride):
        slot = max(frames[index][1] for index in members)
        parity = bytearray(slot)
        for index in members:
            offset, length, frame_digest = frames[index]
            source_bytes = _pread_exact(source, offset, length)
            if _SHA(source_bytes).digest() != frame_digest:
                raise FormatError('input_changed', offset)
            for position, value in enumerate(source_bytes):
                parity[position] ^= value
        emit(struct.pack('<HI', len(members), slot))
        emit(bytes(parity))
    trailer = digest.digest()
    _write_all(output, trailer)
    size += len(trailer)
    if _fingerprint(info) != _fingerprint(os.fstat(source)):
        raise FormatError('input_changed', 0)
    return size, digest.hexdigest()


def create_repair(archive, repair):
    """Validate *archive* completely and publish self-contained repair material.

    The archive must be a regular, byte-stable SNM1 stream that passes the full
    v1 validation and reaches a real EOF.  Legal non-canonical representations
    are retained byte for byte.  Nothing is published unless the entire stream
    validates, so a damaged last frame is rejected like any other malformed
    source, with the existing category and zero-based offset retained.
    """
    try:
        fd = os.open(os.fspath(archive), os.O_RDONLY | os.O_NONBLOCK)
    except OSError as error:
        raise FormatError('input_io', 0) from error
    directory = None
    stage = None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FormatError('input_type', 0)
        frames = _scan(fd, info)
        parent, name = os.path.split(os.fspath(repair))
        if name in ('', '.', '..'):
            raise FormatError('output_io', 0)
        try:
            existing = os.stat(os.fspath(repair))
        except FileNotFoundError:
            existing = None
        except OSError as error:
            raise FormatError('output_io', 0) from error
        if existing is not None and (existing.st_dev, existing.st_ino) == (info.st_dev, info.st_ino):
            raise FormatError('same_file', 0)
        directory = os.open(parent or '.', os.O_RDONLY | os.O_DIRECTORY)
        handle, stage = tempfile.mkstemp(prefix='.snm-repair-', suffix='.stage', dir=parent or '.')
        os.close(handle)
        write = os.open(stage, os.O_WRONLY | os.O_NOFOLLOW)
        try:
            os.fchmod(write, 0o600)
            try:
                size, digest = _emit_repair(fd, write, info, frames)
            except OSError as error:
                raise FormatError('output_io', 0) from error
            os.fsync(write)
        finally:
            os.close(write)
        os.replace(stage, name, src_dir_fd=directory, dst_dir_fd=directory)
        stage = None
        try:
            os.fsync(directory)
        except OSError as error:
            raise FormatError('publication_uncertain', 0) from error
        return dict(frames=len(frames), archive_bytes=sum(length for _, length, _ in frames),
                    repair_bytes=size, sha256=digest)
    except OSError as error:
        raise FormatError('output_io', 0) from error
    finally:
        if stage is not None:
            try:
                os.unlink(stage)
            except OSError:
                pass
        if directory is not None:
            os.close(directory)
        os.close(fd)


build_repair = create_repair


def _parse_repair(repair):
    """Authenticate the whole material and return every row parity."""
    try:
        fd = os.open(os.fspath(repair), os.O_RDONLY | os.O_NONBLOCK)
    except OSError as error:
        raise FormatError('repair_material', 0) from error
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FormatError('repair_material', 0)
        digest = _SHA()
        remaining = info.st_size

        def take(size):
            nonlocal remaining
            if size > remaining:
                raise FormatError('repair_material', 0)
            data = _read_exact(fd, size)
            remaining -= size
            digest.update(data)
            return data

        magic, version, reserved, stride, archive_size, count = _HEADER.unpack(take(_HEADER.size))
        if (magic != _MAGIC or version != _VERSION or reserved != 0
                or stride != _stride(count) or not 1 <= count <= FRAMES
                or not 17 <= archive_size <= STREAM):
            raise FormatError('repair_material', 0)
        entries = []
        expected = 0
        for _ in range(count):
            offset, length, frame_digest = _ENTRY.unpack(take(_ENTRY.size))
            if offset != expected or not 17 <= length <= FRAME or offset + length > archive_size:
                raise FormatError('repair_material', 0)
            entries.append((offset, length, frame_digest))
            expected += length
        if expected != archive_size:
            raise FormatError('repair_material', 0)
        parities = {}
        for row, members in _rows(count, stride):
            member_count, slot = struct.unpack('<HI', take(6))
            if member_count != len(members) or slot != max(entries[index][1] for index in members):
                raise FormatError('repair_material', 0)
            parity = take(slot)
            parities[row] = parity
        if remaining != _TRAILER:
            raise FormatError('repair_material', 0)
        if _read_exact(fd, _TRAILER) != digest.digest():
            raise FormatError('repair_material', 0)
        return stride, archive_size, entries, parities
    finally:
        os.close(fd)


def _shape(indices):
    if isinstance(indices, int) or not isinstance(indices, (list, tuple)):
        raise FormatError('repair_index', 0)
    indices = tuple(indices)
    if (len(indices) not in (1, 2) or any(type(index) is not int for index in indices)
            or any(index < 0 for index in indices)):
        raise FormatError('repair_index', 0)
    if len(indices) == 2 and (indices[0] == indices[1] or abs(indices[0] - indices[1]) != 1):
        raise FormatError('repair_index', 0)
    return indices


def restore_frames(repair, damaged, indices, adjacent=None):
    """Return byte-exact replacement frames from a damaged archive copy.

    *indices* holds one frame index or two adjacent zero-based indices, in any
    order; alternatively pass the first index and *adjacent* as two integers.
    Results follow the requested order and carry each archive offset.  Only the
    surviving members of the involved rows are read from *damaged*.  Any
    failure raises FormatError before an item is returned, and the damaged
    input is never modified.
    """
    if adjacent is not None:
        if not isinstance(indices, int):
            raise FormatError('repair_index', 0)
        indices = (indices, adjacent)
    indices = _shape(indices)
    stride, archive_size, entries, parities = _parse_repair(repair)
    count = len(entries)
    if any(index >= count for index in indices):
        raise FormatError('repair_index', 0)
    needed_rows = {index % stride for index in indices}
    requested = set(indices)
    try:
        fd = os.open(os.fspath(damaged), os.O_RDONLY | os.O_NONBLOCK)
    except OSError as error:
        raise FormatError('archive_io', 0) from error
    try:
        try:
            info = os.fstat(fd)
        except OSError as error:
            raise FormatError('archive_io', 0) from error
        if not stat.S_ISREG(info.st_mode) or info.st_size != archive_size:
            raise FormatError('archive_size', 0)
        recovered = {}
        for row in sorted(needed_rows):
            members = tuple(range(row, count, stride))
            parity = bytearray(parities[row])
            for index in members:
                offset, length, frame_digest = entries[index]
                if index in requested:
                    continue
                survivor = _pread_exact(fd, offset, length)
                if _SHA(survivor).digest() != frame_digest:
                    raise FormatError('source_mismatch', offset)
                if length > len(parity):
                    raise FormatError('repair_material', 0)
                for position, value in enumerate(survivor):
                    parity[position] ^= value
            for index in members:
                if index not in requested:
                    continue
                offset, length, frame_digest = entries[index]
                frame = bytes(parity[:length])
                if _SHA(frame).digest() != frame_digest:
                    raise FormatError('reconstruct_mismatch', offset)
                recovered[index] = frame
        if _fingerprint(info) != _fingerprint(os.fstat(fd)):
            raise FormatError('archive_changed', 0)
        return [Replacement(entries[index][0], recovered[index]) for index in indices]
    finally:
        os.close(fd)


recover_frames = restore_frames

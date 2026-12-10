"""Bounded stream conversion and durable publication on local POSIX filesystems."""
from contextlib import ExitStack
import fcntl
import hashlib
import os
import select
import stat
import time
import unicodedata

from .batch import scan_batch, verify_batch_stage
from .codec import BLOCK, STREAM, Decoder, FormatError, encode

_PRIVATE = '.snm-v1-'


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('write made no progress')
        view = view[written:]


def _scan(fd, compressed, output=None, *, deadline=None, source_size=None):
    digest = hashlib.sha256()
    output_bytes = 0
    decoder = None

    def receive(message):
        nonlocal output_bytes
        raw = encode(message, compressed=False)
        digest.update(raw)
        if output is not None:
            encoded = encode(message) if not compressed else raw
            if output_bytes + len(encoded) > STREAM:
                raise FormatError('output_limit', decoder.offset)
            _write_all(output, encoded)
            output_bytes += len(encoded)

    decoder = Decoder(receive, compressed=compressed)
    try:
        while True:
            if deadline is not None:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                    raise FormatError('input_timeout', decoder.offset)
            # One extra byte checks the physical end when the size is known or a budget is reached.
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
    return dict(frames=decoder.frames, input_bytes=decoder.offset, output_bytes=output_bytes,
                raw_bytes=decoder.expanded, sha256=digest.hexdigest())


def _target(parent, name, source, offset):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise FormatError('target_type', offset)
    if (info.st_dev, info.st_ino) == (source.st_dev, source.st_ino):
        raise FormatError('same_file', offset)
    return _fingerprint(info)


def _owned(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
            and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600)


def _remove_stage(parent, name):
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return
    if not _owned(info):
        raise FormatError('stage_identity', 0)
    os.unlink(name, dir_fd=parent)


def _publish(source_fd, source, compressed, destination, deadline, before_replace,
             batch_limit=None):
    directory, name = os.path.split(os.fspath(destination))
    if name in ('', '.', '..') or name.casefold().startswith(_PRIVATE):
        raise FormatError('target_name', 0)
    lock_name = unicodedata.normalize('NFC', name.casefold())
    key = _PRIVATE + hashlib.sha256(os.fsencode(lock_name)).hexdigest()
    stage_name = key + '.stage'
    with ExitStack() as opened:
        parent = os.open(directory or '.', os.O_RDONLY | os.O_DIRECTORY)
        opened.callback(os.close, parent)
        try:
            # A persistent lock inode avoids unlink-and-recreate races.
            lock_flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
            try:
                lock = os.open(key + '.lock', lock_flags | os.O_CREAT | os.O_EXCL,
                               0o600, dir_fd=parent)
            except FileExistsError:
                lock = os.open(key + '.lock', lock_flags, dir_fd=parent)
                opened.callback(os.close, lock)
            else:
                opened.callback(os.close, lock)
                os.fchmod(lock, 0o600)
        except OSError as error:
            raise FormatError('lock_io', 0) from error
        if not _owned(os.fstat(lock)):
            raise FormatError('lock_identity', 0)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise FormatError('busy', 0) from error
        original = _target(parent, name, source, 0)
        _remove_stage(parent, stage_name)
        fd = os.open(stage_name, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=parent)
        opened.callback(os.close, fd)
        published = False
        offset = 0
        try:
            os.fchmod(fd, 0o600)
            size = source.st_size if stat.S_ISREG(source.st_mode) else None
            if batch_limit is not None:
                result = scan_batch(source_fd, batch_limit, fd,
                                    deadline=deadline, source_size=size)
                offset = result['input_bytes']
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    checked = verify_batch_stage(fd, source_size=result['output_bytes'])
                except FormatError as error:
                    raise FormatError('stage_verify', offset) from error
                if (checked['frames'] != result['frames']
                        or checked['entry_sha256'] != result['entry_sha256']
                        or checked['entry_bytes'] != result['entry_bytes']
                        or checked['input_bytes'] != result['output_bytes']):
                    raise FormatError('stage_verify', offset)
            else:
                result = _scan(source_fd, compressed, fd, deadline=deadline, source_size=size)
                offset = result['input_bytes']
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    checked = _scan(fd, not compressed, source_size=result['output_bytes'])
                except FormatError as error:
                    raise FormatError('stage_verify', offset) from error
                if any(checked[k] != result[k] for k in ('frames', 'raw_bytes', 'sha256')) or checked['input_bytes'] != result['output_bytes']:
                    raise FormatError('stage_verify', offset)
            os.fsync(fd)
            if before_replace is not None:
                before_replace()
            if size is not None and _fingerprint(source) != _fingerprint(os.fstat(source_fd)):
                raise FormatError('input_changed', offset)
            if _target(parent, name, source, offset) != original:
                raise FormatError('target_changed', offset)
            os.replace(stage_name, name, src_dir_fd=parent, dst_dir_fd=parent)
            published = True
            try:
                os.fsync(parent)
            except OSError as error:
                raise FormatError('publication_uncertain', offset) from error
            return result
        except OSError as error:
            raise FormatError('output_io', offset) from error
        finally:
            if not published:
                _remove_stage(parent, stage_name)


BATCH_ACTIONS = ('batch', 'split', 'segment')


def run(action, source, destination=None, *, stdin_fd=0, before_replace=None,
        frame_limit=None):
    """Execute the same file operation as the CLI."""
    if action in BATCH_ACTIONS:
        action = 'batch'
    if action not in ('encode', 'decode', 'verify', 'batch') or (destination is None) != (action == 'verify'):
        raise ValueError('invalid file operation')
    with ExitStack() as opened:
        try:
            fd = stdin_fd if source == '-' else os.open(source, os.O_RDONLY | os.O_NONBLOCK)
            if source != '-':
                opened.callback(os.close, fd)
            info = os.fstat(fd)
        except OSError as error:
            raise FormatError('input_io', 0) from error
        regular = stat.S_ISREG(info.st_mode)
        if source != '-' and not regular:
            raise FormatError('input_type', 0)
        deadline = None if regular else time.monotonic() + 60
        if action == 'batch':
            if not (type(frame_limit) is int and not isinstance(frame_limit, bool)
                    and 17 <= frame_limit <= 65535):
                raise ValueError('frame_limit must be an integer in [17, 65535]')
            try:
                return _publish(fd, info, True, destination, deadline,
                                before_replace, batch_limit=frame_limit)
            except OSError as error:
                raise FormatError('output_io', 0) from error
        if action != 'verify':
            try:
                return _publish(fd, info, action == 'decode', destination, deadline, before_replace)
            except OSError as error:
                raise FormatError('output_io', 0) from error
        result = _scan(fd, True, deadline=deadline)
        if regular and _fingerprint(info) != _fingerprint(os.fstat(fd)):
            raise FormatError('input_changed', result['input_bytes'])
        return result

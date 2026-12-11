"""Opt-in single-receipt ingestion for the local directory queue.

A receipt is exactly one well formed SNM1 v1 frame.  The queue hands the
receiver an independent, forward-only byte source together with a trusted
total byte count for that receipt.  The receiver parses the frame while it is
being read and rejects a receipt as soon as a wire-order violation is known -
without waiting for the trailing CRC and without reading the next receipt.

The public entry point is ReceiptReceiver.  It is separate from the streaming
codec.Decoder, whose behaviour is unchanged.
"""
import zlib

from .codec import (
    FRAME,
    HEADER,
    ITEMS,
    JUMPS,
    LABELS,
    NAME,
    OPAQUE,
    U16,
    U32,
    FormatError,
    Message,
    Question,
    Record,
)

#: Largest number of bytes requested from a receipt source in one read.
#: Bounding the read is what keeps early rejection from touching the rest of
#: the receipt: the measured malformed sample is refused after 256 bytes.
READ_CHUNK = 256

#: Both v1 representations are accepted; the magic selects literal-only or
#: pointer-aware name parsing.
MAGICS = {True: b'SNM1', False: b'SNR1'}


class ReceiptSource:
    """Duck-typed per-receipt source supplied by the directory queue.

    ``size`` is the trusted total byte count of this receipt, including the
    header and CRC.  ``read(n)`` may return fewer than ``n`` bytes and is
    forward-only.  ``cancel()`` tells the queue that the remainder of this
    receipt will not be consumed; the queue may then hand out the next one.
    """

    @property
    def size(self):
        raise NotImplementedError

    def read(self, size):
        raise NotImplementedError

    def cancel(self):
        raise NotImplementedError


class _Wire:
    """Resumable parser for one complete v1 frame.

    The parser is a generator.  It yields the still-missing byte count when the
    next construct cannot be decided from the bytes buffered so far and returns
    the decoded :class:`~.codec.Message` when the frame and CRC are complete.
    Offsets are relative to the first byte of the receipt, matching the v1
    diagnostic coordinates used by :class:`~.codec.Decoder`.
    """

    __slots__ = ('data', 'size', 'end', 'pos', 'expanded', 'targets', 'compressed')

    def __init__(self, data, size):
        self.data = data
        self.size = size
        self.end = size - U32.size
        self.pos = 0
        self.expanded = HEADER.size + U32.size
        self.targets = {}
        self.compressed = True

    def fail(self, category, offset):
        raise FormatError(category, offset)

    def charge(self, size, offset):
        if self.expanded + size > FRAME:
            self.fail('expanded_limit', offset)
        self.expanded += size

    def take(self, size):
        """Yield the still-missing byte count until ``size`` bytes are buffered."""
        while len(self.data) < self.pos + size:
            yield self.pos + size - len(self.data)
        start = self.pos
        self.pos += size
        return bytes(self.data[start:self.pos])

    def byte(self):
        return (yield from self.take(1))[0]

    def field(self):
        start = self.pos
        if start + U16.size > self.end:
            self.fail('field_bounds', start)
        self.charge(U16.size, start)
        return U16.unpack((yield from self.take(U16.size)))[0]

    def name(self, end, *, nested=False):
        start = self.pos
        spans = []
        suffix = ()
        jumps = 0
        wire_size = 1
        while True:
            mark = self.pos
            if mark >= end:
                self.fail('name_bounds', mark)
            token = yield from self.byte()
            if token == 0:
                break
            if 1 <= token <= 63:
                if self.pos + token > end:
                    self.fail('label_bounds', mark)
                wire_size += token + 1
                if len(spans) == LABELS or wire_size > NAME:
                    self.fail('name_limit', mark)
                label = yield from self.take(token)
                spans.append((mark, token, label))
                continue
            if token != 128 or not self.compressed:
                self.fail('name_token', mark)
            if self.pos + U16.size > end:
                self.fail('pointer', mark)
            target = U16.unpack((yield from self.take(U16.size)))[0]
            if target >= mark or target not in self.targets:
                self.fail('pointer', mark)
            suffix, previous_jumps, suffix_size = self.targets[target]
            jumps = previous_jumps + 1
            if jumps > JUMPS:
                self.fail('pointer', mark)
            wire_size += suffix_size - 1
            if len(spans) + len(suffix) > LABELS or wire_size > NAME:
                self.fail('name_limit', mark)
            break
        if nested and self.pos != end:
            self.fail('nested_length', self.pos)
        self.charge(wire_size, start)
        name = tuple(label for _, _, label in spans) + suffix
        # Only a completed name contributes pointer targets, and every literal
        # label in it is addressable at its length-byte position.
        if self.compressed:
            for index, (mark, size, _label) in enumerate(spans):
                self.targets[mark] = (name[index:], jumps, wire_size)
                wire_size -= size + 1
        return name

    def parse(self):
        magic = yield from self.take(4)
        if magic not in MAGICS.values():
            self.fail('magic', 0)
        self.compressed = magic == MAGICS[True]
        if (yield from self.byte()) != 1:
            self.fail('version', 4)
        declared = U32.unpack((yield from self.take(U32.size)))[0]
        if not 17 <= declared <= FRAME or declared != self.size:
            self.fail('frame_length', 5)
        questions = U16.unpack((yield from self.take(U16.size)))[0]
        if questions > ITEMS:
            self.fail('count_limit', 9)
        records = U16.unpack((yield from self.take(U16.size)))[0]
        if records > ITEMS:
            self.fail('count_limit', 11)

        result_questions = []
        for _ in range(questions):
            name = yield from self.name(self.end)
            result_questions.append(Question(name, (yield from self.field())))
        result_records = []
        for _ in range(records):
            owner = yield from self.name(self.end)
            kind = yield from self.field()
            size_at = self.pos
            size = yield from self.field()
            stop = self.pos + size
            if stop > self.end:
                self.fail('payload_bounds', size_at)
            if kind == 1:
                payload = yield from self.name(stop, nested=True)
            else:
                if size > OPAQUE:
                    self.fail('payload_limit', size_at)
                self.charge(size, size_at)
                payload = yield from self.take(size)
            result_records.append(Record(owner, kind, payload))
        if self.pos != self.end:
            self.fail('body_length', self.pos)
        expected = U32.unpack((yield from self.take(U32.size)))[0]
        if zlib.crc32(memoryview(self.data)[:self.end]) != expected:
            self.fail('crc', self.end)
        return Message(tuple(result_questions), tuple(result_records))


def _cancel(source):
    cancel = getattr(source, 'cancel', None)
    if callable(cancel):
        try:
            cancel()
        except Exception:
            # The format diagnostic is the useful result; cancellation is
            # best effort if the queue itself is failing.
            pass


def _receive(source):
    """Read exactly one receipt from *source* and return its message."""
    read = getattr(source, 'read', None)
    cancel = getattr(source, 'cancel', None)
    size = getattr(source, 'size', None)
    if callable(size):
        size = size()
    if not callable(read) or not callable(cancel):
        raise TypeError('source must provide read() and cancel()')
    if type(size) is not int:
        raise TypeError('source.size must be an integer')
    if not 17 <= size <= FRAME:
        raise FormatError('frame_length', 5)

    data = bytearray()
    wire = _Wire(data, size)
    parser = wire.parse()
    received = 0
    while True:
        try:
            wanted = next(parser)
        except StopIteration as finished:
            return finished.value
        remaining = size - received
        if remaining <= 0:
            # A conforming parser never asks past the trusted end.
            raise FormatError('truncated', received)
        request = min(wanted, READ_CHUNK, remaining)
        chunk = memoryview(read(request)).cast('B')
        if not len(chunk):
            raise FormatError('truncated', received)
        # Never consume beyond this receipt, even if the source over-delivers.
        accepted = chunk[:request]
        data.extend(accepted)
        received += len(accepted)


class ReceiptReceiver:
    """Synchronous, reusable receiver for individual queued receipts.

    ``handler`` is the directory processor.  It is called exactly once for
    every complete, checksum-valid receipt that passes structural and
    expansion-limit validation.  A malformed receipt raises
    :class:`~.codec.FormatError` with the v1 category and a receipt-relative
    offset, and the source is cancelled.  The instance stays usable for the
    next receipt without an explicit reset.

    Calling :meth:`receive` again from inside the handler fails immediately
    with ``FormatError('reentry', 0)`` and does not read the new source.
    """

    __slots__ = ('handler', '_busy')

    def __init__(self, handler):
        if not callable(handler):
            raise TypeError('handler must be callable')
        self.handler = handler
        self._busy = False

    def receive(self, source):
        if self._busy:
            raise FormatError('reentry', 0)
        self._busy = True
        try:
            try:
                message = _receive(source)
            except FormatError:
                _cancel(source)
                raise
            try:
                self.handler(message)
            except Exception as error:
                # Delivery failed; never retried on behalf of the caller.
                raise FormatError('receiver', 0) from error
            return message
        finally:
            self._busy = False


def receive_receipt(source, handler):
    """Deliver one receipt from *source* through a one-shot receiver."""
    return ReceiptReceiver(handler).receive(source)


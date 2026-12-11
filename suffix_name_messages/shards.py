"""Shard-based send/receive/recovery for SNM1 v1 receipts on local queues.

The stream decoder in :mod:`suffix_name_messages.codec` consumes an ordered
byte stream.  Embedded callers instead hand fragments through their own local
queue, where fragments of different receipts interleave, fragments may be
redelivered and ranges may be lost.  This module adds three pieces:

* :class:`ShardSender` validates one complete SNM1/SNR1 v1 frame exactly once
  and emits contiguous fragments bounded by a caller-chosen cap of 1..2048
  bytes.  The original frame bytes are never re-encoded, so legal
  non-canonical wire representations survive byte-for-byte.
* :class:`ShardReceiver` owns four fixed slots.  Every delivery is opened
  explicitly with its queue-provided ``(slot, delivery_id, total_length)``
  identity (the delivery number is a strictly increasing unsigned 64-bit
  value inside a slot).  Fragments may arrive from any offset; identical
  overlapping repeats are accepted, conflicting overlaps and out-of-range
  ranges reject the whole delivery, and a frame is delivered at most once
  after full v1 validation against the declared total length.
* :class:`RetransmitRequest` / :meth:`ShardReceiver.repair_request` produce
  at most two non-empty, non-overlapping half-open byte intervals per ask;
  :meth:`ShardSender.resend` consumes such a request and re-emits only the
  original bytes of the requested intervals, still respecting the fragment
  cap.  Identity or interval problems are rejected before any fragment is
  emitted.

The receiver keeps line data for unfinished deliveries in a single bounded
accounting pool (:data:`STORAGE_LIMIT` = 65,664 bytes, which is exactly one
65,535-byte frame plus three 43-byte README example frames).  Full frame
spans are reserved at open (holes count); duplicate fragments are checked in
place and never retained as extra copies; terminated deliveries leave only
one latest ended id per slot.  No disk state is used.
"""
from collections import deque
from dataclasses import dataclass, field

from .codec import FRAME, HEADER, ITEMS, FormatError, _Body

SLOT_COUNT = 4
MIN_FRAME_LENGTH = 17
MAX_FRAME_LENGTH = FRAME
MIN_FRAGMENT_CAP = 1
MAX_FRAGMENT_CAP = 2048
MAX_REQUEST_INTERVALS = 2
U64_MAX = (1 << 64) - 1
#: Total retained line-data budget across all unfinished deliveries.
STORAGE_LIMIT = 65_664

_STORED = 'stored'
_DUPLICATE = 'duplicate'
_DELIVERED = 'delivered'
_STALE = 'stale'
_UNKNOWN = 'unknown'
_REJECTED = 'rejected'
_REQUEST = 'request'
_ENDED = 'ended'


class ShardError(Exception):
    """Base class for shard exchange protocol failures."""

    code = 'shard_error'


class ShardProtocolError(ShardError):
    """An argument, envelope or request violates the shard protocol."""

    code = 'protocol'


class SlotBusy(ShardError):
    """The slot already has an unfinished delivery."""

    code = 'slot_busy'


class ShardSpaceRetry(ShardError):
    """The line-data budget cannot reserve the delivery right now.

    The condition is retryable: no state is changed by the failed open and
    bytes already retained for other deliveries stay valid.  Retry after a
    delivery is delivered, rejected or cancelled.
    """

    code = 'space_retry'
    retryable = True


def _u64(value, name):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ShardProtocolError(f'{name} must be an unsigned 64-bit integer')
    if not 0 <= value <= U64_MAX:
        raise ShardProtocolError(f'{name} is outside unsigned 64-bit range')
    return value


def _slot(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < SLOT_COUNT:
        raise ShardProtocolError(f'slot must be an integer in 0..{SLOT_COUNT - 1}')
    return value


def _bytes_like(value):
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise ShardProtocolError('fragment data must be bytes-like')


def validate_exact_frame(frame):
    """Validate that ``frame`` is exactly one complete legal v1 frame.

    Returns the decoded :class:`~suffix_name_messages.codec.Message`.
    Raises :class:`FormatError` with the original v1 category and a
    zero-based in-frame offset.  Both ``SNM1`` (compressed) and ``SNR1``
    (literal) magics are accepted; the shard contract itself is SNM1.
    """
    data = _bytes_like(frame)
    length = len(data)
    if length < HEADER.size:
        # Not even a 13-byte fixed header; point at the length field slot.
        raise FormatError('frame_length', 5 if length >= 6 else 0)
    magic, version, declared, questions, records = HEADER.unpack_from(data, 0)
    if magic not in (b'SNM1', b'SNR1'):
        raise FormatError('magic', 0)
    compressed = magic == b'SNM1'
    if version != 1:
        raise FormatError('version', 4)
    if not MIN_FRAME_LENGTH <= declared <= MAX_FRAME_LENGTH:
        raise FormatError('frame_length', 5)
    # Exactly one frame: the buffer must end at the declared frame end.
    if declared != length:
        raise FormatError('frame_length', 5)
    if questions > ITEMS:
        raise FormatError('count_limit', 9)
    if records > ITEMS:
        raise FormatError('count_limit', 11)
    return _Body(data, 0, compressed).parse()


@dataclass(frozen=True, slots=True)
class Fragment:
    """One queue fragment: delivery identity, in-frame offset and raw bytes."""

    slot: int
    delivery_id: int
    offset: int
    data: bytes

    def __post_init__(self):
        _slot(self.slot)
        _u64(self.delivery_id, 'delivery_id')
        if isinstance(self.offset, bool) or not isinstance(self.offset, int) or self.offset < 0:
            raise ShardProtocolError('fragment offset must be a non-negative integer')
        object.__setattr__(self, 'data', _bytes_like(self.data))
        if not self.data:
            raise ShardProtocolError('fragment data must be non-empty')

    @property
    def end(self):
        return self.offset + len(self.data)


@dataclass(frozen=True, slots=True)
class RetransmitRequest:
    """Up to two non-empty, non-overlapping half-open in-frame intervals."""

    slot: int
    delivery_id: int
    intervals: tuple[tuple[int, int], ...] = field(default=())

    def __post_init__(self):
        _slot(self.slot)
        _u64(self.delivery_id, 'delivery_id')
        if not isinstance(self.intervals, tuple):
            raise ShardProtocolError('intervals must be a tuple of (start, end) pairs')
        if not 1 <= len(self.intervals) <= MAX_REQUEST_INTERVALS:
            raise ShardProtocolError('a request needs 1..2 intervals')
        normalized = []
        previous_end = -1
        for interval in self.intervals:
            if (not isinstance(interval, tuple) or len(interval) != 2
                    or any(isinstance(v, bool) or not isinstance(v, int) for v in interval)):
                raise ShardProtocolError('interval must be a (start, end) integer pair')
            start, end = interval
            if not 0 <= start < end:
                raise ShardProtocolError('interval must be a non-empty half-open range')
            if start < previous_end:
                raise ShardProtocolError('intervals must be pairwise non-overlapping')
            normalized.append((start, end))
            previous_end = end
        object.__setattr__(self, 'intervals', tuple(normalized))

    def covers_missing(self, holes):
        """Whether at least one interval intersects a current missing run."""
        for start, end in self.intervals:
            for h0, h1 in holes:
                if start < h1 and h0 < end:
                    return True
        return False


@dataclass(frozen=True, slots=True)
class Delivery:
    """A delivered receipt: identity, exact original frame bytes and object."""

    slot: int
    delivery_id: int
    frame: bytes
    message: object


@dataclass(frozen=True, slots=True)
class ReceiveResult:
    """Outcome of :meth:`ShardReceiver.receive_fragment`."""

    status: str
    fragment: Fragment | None = None
    delivery: Delivery | None = None
    rejection: FormatError | None = None

    @property
    def accepted(self):
        return self.status in (_STORED, _DUPLICATE, _DELIVERED)

    @property
    def rejected(self):
        return self.status == _REJECTED


@dataclass(frozen=True, slots=True)
class RepairAnswer:
    """Result of asking the receiver for a repair request."""

    status: str
    request: RetransmitRequest | None = None

    @property
    def ended(self):
        return self.status == _ENDED


class _SlotState:
    __slots__ = ('delivery_id', 'length', 'buffer', 'holes', 'received_bytes')

    def __init__(self, delivery_id, length):
        self.delivery_id = delivery_id
        self.length = length
        # Full span reserved up front: holes count against the budget.
        self.buffer = bytearray(length)
        # Sorted, disjoint, non-empty half-open missing runs.
        self.holes = [(0, length)]
        self.received_bytes = 0


def _slice_chunks(frame, start, end, cap):
    """Yield ``(offset, bytes)`` chunks of ``frame[start:end]`` at <= cap."""
    cursor = start
    while cursor < end:
        stop = min(cursor + cap, end)
        yield cursor, bytes(frame[cursor:stop])
        cursor = stop


def fragment_frame(frame, *, slot, delivery_id, max_payload):
    """Validate one complete frame and return its ordered initial fragments.

    Functional form of :class:`ShardSender` for callers that only need the
    initial fragment list and do not keep the sender for later resends.
    """
    sender = ShardSender(frame, slot=slot, delivery_id=delivery_id,
                         max_payload=max_payload)
    return sender.fragments()


# Readable aliases for the two wire value objects.
ShardFragment = Fragment
RepairRequest = RetransmitRequest


class ShardSender:
    """Validates one complete frame and emits cap-bounded fragments."""

    def __init__(self, frame, *, slot, delivery_id, max_payload):
        self.message = validate_exact_frame(frame)
        self._frame = _bytes_like(frame)
        self.slot = _slot(slot)
        self.delivery_id = _u64(delivery_id, 'delivery_id')
        if isinstance(max_payload, bool) or not isinstance(max_payload, int):
            raise ShardProtocolError('max_payload must be an integer')
        if not MIN_FRAGMENT_CAP <= max_payload <= MAX_FRAGMENT_CAP:
            raise ShardProtocolError(
                f'max_payload must be {MIN_FRAGMENT_CAP}..{MAX_FRAGMENT_CAP}')
        self.max_payload = max_payload

    @property
    def frame(self):
        """The original, byte-for-byte preserved frame."""
        return self._frame

    @property
    def length(self):
        return len(self._frame)

    def _stamp(self, offset, data):
        return Fragment(self.slot, self.delivery_id, offset, data)

    def fragments(self):
        """All initial fragments as a deterministic ordered list."""
        return [self._stamp(offset, data)
                for offset, data in _slice_chunks(self._frame, 0, len(self._frame),
                                                 self.max_payload)]

    def iter_fragments(self):
        """Iterate initial fragments without materializing the whole list."""
        for offset, data in _slice_chunks(self._frame, 0, len(self._frame),
                                         self.max_payload):
            yield self._stamp(offset, data)

    def resend(self, request):
        """Consume a receiver repair request and return resend fragments.

        Every check that can reject happens before any fragment object is
        returned, so a bad identity/range/request never emits partial work.
        The requested intervals are re-fragmented independently at the
        configured cap; only bytes inside the intervals are carried.
        """
        if not isinstance(request, RetransmitRequest):
            raise ShardProtocolError('request must be a RetransmitRequest')
        if request.slot != self.slot or request.delivery_id != self.delivery_id:
            raise ShardProtocolError('repair request delivery identity does not match sender')
        length = len(self._frame)
        for start, end in request.intervals:
            if end > length:
                raise FormatError('interval_bounds', end)
        emitted = []
        for start, end in request.intervals:
            for offset, data in _slice_chunks(self._frame, start, end, self.max_payload):
                emitted.append(self._stamp(offset, data))
        return emitted


class ShardReceiver:
    """Four-slot out-of-order fragment receiver with bounded line storage."""

    def __init__(self, *, on_delivery=None, storage_limit=STORAGE_LIMIT):
        if isinstance(storage_limit, bool) or not isinstance(storage_limit, int) or storage_limit < MIN_FRAME_LENGTH:
            raise ShardProtocolError('storage_limit must be a positive integer')
        if on_delivery is not None and not callable(on_delivery):
            raise ShardProtocolError('on_delivery must be callable')
        self._limit = storage_limit
        self._slots: list[_SlotState | None] = [None] * SLOT_COUNT
        # Only the latest terminated id per slot is retained: state does not
        # grow with the number of finished deliveries.
        self._ended: list[int | None] = [None] * SLOT_COUNT
        self._on_delivery = on_delivery
        self._delivered = deque()
        self.storage_bytes = 0
        self.storage_peak = 0

    # -- lifecycle ---------------------------------------------------------

    @property
    def storage_limit(self):
        return self._limit

    def open_delivery(self, slot, delivery_id, total_length):
        """Explicitly open a delivery on a fixed slot.

        Raises :class:`SlotBusy` if the slot still has an unfinished
        delivery, :class:`ShardSpaceRetry` if reserving ``total_length``
        would exceed the pool, or :class:`ShardProtocolError` for bad
        identity/length or re-opening an already ended delivery number.
        """
        slot = _slot(slot)
        delivery_id = _u64(delivery_id, 'delivery_id')
        if isinstance(total_length, bool) or not isinstance(total_length, int):
            raise ShardProtocolError('total_length must be an integer')
        if not MIN_FRAME_LENGTH <= total_length <= MAX_FRAME_LENGTH:
            raise ShardProtocolError(
                f'total_length must be {MIN_FRAME_LENGTH}..{MAX_FRAME_LENGTH}')
        current = self._slots[slot]
        if current is not None:
            raise SlotBusy(f'slot {slot} already has delivery {current.delivery_id} active')
        last_ended = self._ended[slot]
        if last_ended is not None and delivery_id <= last_ended:
            raise ShardProtocolError(
                f'delivery id {delivery_id} on slot {slot} has already ended '
                f'(latest ended {last_ended})')
        if self.storage_bytes + total_length > self._limit:
            raise ShardSpaceRetry(
                f'storage pool: {self.storage_bytes} reserved + {total_length} requested '
                f'exceeds {self._limit}')
        self._slots[slot] = _SlotState(delivery_id, total_length)
        self.storage_bytes += total_length
        if self.storage_bytes > self.storage_peak:
            self.storage_peak = self.storage_bytes

    def cancel(self, slot, delivery_id=None):
        """Cancel the active delivery on a slot and release its data.

        With ``delivery_id`` the cancel only applies when it matches the
        active delivery.  Returns whether an active delivery was released.
        """
        slot = _slot(slot)
        state = self._slots[slot]
        if state is None:
            return False
        if delivery_id is not None and delivery_id != state.delivery_id:
            raise ShardProtocolError('cancel delivery identity does not match active delivery')
        self._terminate(slot, state, state.delivery_id)
        return True

    def active(self):
        """Snapshot of ``(slot, delivery_id, total_length, missing_bytes)``."""
        result = []
        for slot, state in enumerate(self._slots):
            if state is not None:
                missing = sum(end - start for start, end in state.holes)
                result.append((slot, state.delivery_id, state.length, missing))
        return result

    def poll_deliveries(self):
        """Drain and return all deliveries completed since the last poll."""
        items = list(self._delivered)
        self._delivered.clear()
        return items

    # -- ingestion ---------------------------------------------------------

    def receive_fragment(self, fragment):
        if not isinstance(fragment, Fragment):
            raise ShardProtocolError('receive_fragment expects a Fragment')
        slot = fragment.slot
        state = self._slots[slot]
        if state is None or state.delivery_id != fragment.delivery_id:
            if self._is_ended_identity(slot, fragment.delivery_id):
                # Redelivery of a finished delivery (queue resend / late old
                # fragment): never deliver again and never touch current work.
                return ReceiveResult(_STALE, fragment=fragment)
            return ReceiveResult(_UNKNOWN, fragment=fragment)

        offset = fragment.offset
        data = fragment.data
        end = offset + len(data)
        length = state.length

        if offset > length or end > length:
            point = offset if offset > length else length
            return self._reject(slot, state, fragment.delivery_id,
                                FormatError('fragment_bounds', point), fragment)

        mismatch = self._find_conflict(state, offset, data)
        if mismatch is not None:
            category, bad_offset = mismatch
            return self._reject(slot, state, fragment.delivery_id,
                                FormatError(category, bad_offset), fragment)

        new_bytes = self._apply_bytes(state, offset, data)
        if new_bytes == 0:
            return ReceiveResult(_DUPLICATE, fragment=fragment)
        if not state.holes:
            return self._complete(slot, state, fragment)
        return ReceiveResult(_STORED, fragment=fragment)

    def repair_request(self, slot, delivery_id):
        """Return a bounded repair request for an unfinished delivery.

        The planner returns the first two missing runs in offset order, each
        as one exact half-open interval, so a request always carries 1..2
        non-overlapping intervals that each cover missing bytes.  Asking for
        a delivery that has already ended returns :class:`RepairAnswer` with
        status ``ended``.
        """
        slot = _slot(slot)
        delivery_id = _u64(delivery_id, 'delivery_id')
        state = self._slots[slot]
        if state is not None and state.delivery_id != delivery_id:
            raise ShardProtocolError('repair request identity does not match active delivery')
        if state is None:
            return RepairAnswer(_ENDED)
        chosen = tuple(state.holes[:MAX_REQUEST_INTERVALS])
        if not chosen:
            return RepairAnswer(_ENDED)
        request = RetransmitRequest(slot, delivery_id, chosen)
        return RepairAnswer(_REQUEST, request)

    # -- internals ---------------------------------------------------------

    def _is_ended_identity(self, slot, delivery_id):
        last_ended = self._ended[slot]
        return last_ended is not None and delivery_id <= last_ended

    def _find_conflict(self, state, offset, data):
        """Return ``(category, offset)`` for the first differing covered byte."""
        covered = []
        cursor = 0
        for start, end in state.holes:
            if cursor < start:
                covered.append((cursor, start))
            cursor = end
        if cursor < state.length:
            covered.append((cursor, state.length))
        for c0, c1 in covered:
            lo = max(offset, c0)
            hi = min(offset + len(data), c1)
            if lo >= hi:
                continue
            have = state.buffer[lo:hi]
            want = data[lo - offset:hi - offset]
            if have != want:
                for index, (a, b) in enumerate(zip(have, want)):
                    if a != b:
                        return 'overlap_conflict', lo + index
                return 'overlap_conflict', lo
        return None

    @staticmethod
    def _apply_bytes(state, offset, data):
        """Write fragment bytes and subtract the range from the hole map.

        Returns the number of bytes that were still missing before this
        fragment (i.e. newly covered frame bytes).
        """
        length = len(data)
        end = offset + length
        state.buffer[offset:end] = data
        added = 0
        new_holes = []
        for h0, h1 in state.holes:
            if end <= h0 or offset >= h1:
                new_holes.append((h0, h1))
                continue
            added += min(end, h1) - max(offset, h0)
            if offset > h0:
                new_holes.append((h0, min(offset, h1)))
            if end < h1:
                new_holes.append((max(end, h0), h1))
        state.holes = new_holes
        state.received_bytes += added
        return added

    def _terminate(self, slot, state, delivery_id):
        self.storage_bytes -= state.length
        self._slots[slot] = None
        self._ended[slot] = delivery_id

    def _reject(self, slot, state, delivery_id, error, fragment):
        self._terminate(slot, state, delivery_id)
        return ReceiveResult(_REJECTED, fragment=fragment, rejection=error)

    def _complete(self, slot, state, fragment):
        delivery_id = state.delivery_id
        # Synchronous full validation uses one current-frame temporary copy.
        frame = bytes(state.buffer)
        try:
            message = validate_exact_frame(frame)
        except FormatError as error:
            return self._reject(slot, state, delivery_id, error, fragment)
        delivery = Delivery(slot, delivery_id, frame, message)
        self._terminate(slot, state, delivery_id)
        # Exactly one sink: a caller callback owns the delivery; otherwise it
        # waits in the drainable pull queue.  Completed frames are no longer
        # pending-receive storage and are not retained twice.
        if self._on_delivery is not None:
            self._on_delivery(delivery)
        else:
            self._delivered.append(delivery)
        return ReceiveResult(_DELIVERED, fragment=fragment, delivery=delivery)

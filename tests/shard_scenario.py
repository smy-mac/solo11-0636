"""Fixed offline shard-acceptance scenario (no random input).

Drives one Python process interleaving four slots:

* slot 0: the 65,535-byte SNM1 frame from the task (16 root-owner type-42
  records, payload ``0x78``, 15 x 4096 + 3998);
* slots 1..3: three copies of the README's 43-byte golden SNM1 frame
  (``oracle.GOLD``).

The big frame loses exactly the prescribed byte ranges
``[0,13)``, ``[113,114)`` and ``[314,315)``; every other byte is delivered
through cap-bounded fragments in a fixed bit-reversal permutation, with
deterministic duplicate redeliveries and a late fragment for an ended small
slot.  The three small receipts must be delivered before the big one.
Repair traffic is generated solely from receiver-issued
:class:`~suffix_name_messages.shards.RetransmitRequest` objects and consumed
by the :class:`~suffix_name_messages.shards.ShardSender`.
"""
from collections import Counter
import hashlib
import zlib

from oracle import GOLD, GOLD_OBJECT, load
from suffix_name_messages import Message, Record, encode
from suffix_name_messages.shards import (
    Fragment,
    RetransmitRequest,
    ShardReceiver,
    ShardSender,
)

BIG_SLOT = 0
SMALL_SLOTS = (1, 2, 3)
DELIVERY_ID = 1
BIG_MTU = 64
SMALL_MTU = 16
BIT_REVERSAL_BITS = 10
WITHHELD = ((0, 13), (113, 114), (314, 315))
# Fixed out-of-order permutations of each small frame's grid fragments.
SMALL_ORDERS = {1: (2, 0, 1), 2: (1, 2, 0), 3: (0, 2, 1)}
MAX_REQUESTS = 2
MAX_REPAIR_BYTES = 215
STORAGE_CEILING = 65_664


def object_tuple(message):
    return (
        tuple((item.name, item.type) for item in message.questions),
        tuple((item.owner, item.type, item.payload) for item in message.records),
    )


def build_big_frame():
    """The prescribed 65,535-byte legal SNM1 frame."""
    records = tuple(
        Record((), 42, b'\x78' * (4096 if index < 15 else 3998))
        for index in range(16)
    )
    frame = encode(Message((), records), compressed=True)
    assert len(frame) == 65_535
    assert frame[:4] == b'SNM1'
    assert int.from_bytes(frame[5:9], 'little') == 65_535
    return frame


def independent_check_big(frame, message):
    """Cross-check the big frame with the independent literal oracle.

    The big frame uses only literal names and opaque payloads, so relabelling
    SNM1->SNR1 and recomputing the CRC lets the independent ``oracle.load``
    interpreter parse it without touching the production codec.
    """
    relabelled = b'SNR1' + frame[4:-4]
    relabelled += zlib.crc32(relabelled).to_bytes(4, 'little')
    parsed = load(relabelled)
    assert len(parsed) == 1
    assert parsed[0] == object_tuple(message)
    questions, records = parsed[0]
    assert questions == ()
    assert len(records) == 16
    assert tuple(owner for owner, _kind, _payload in records) == ((),) * 16
    assert tuple(kind for _owner, kind, _payload in records) == (42,) * 16
    lengths = [len(payload) for _owner, _kind, payload in records]
    assert lengths == [4096] * 15 + [3998]
    assert all(set(payload) == {0x78} for _owner, _kind, payload in records)


def bit_reversal(value, bits):
    result = 0
    for _ in range(bits):
        result = (result << 1) | (value & 1)
        value >>= 1
    return result


def complement_ranges(start, end, drops):
    """Return the non-empty sub-ranges of [start, end) outside ``drops``."""
    pieces = []
    cursor = start
    for drop_start, drop_end in sorted(drops):
        if drop_end <= cursor or drop_start >= end:
            continue
        if drop_start > cursor:
            pieces.append((cursor, min(drop_start, end)))
        cursor = max(cursor, drop_end)
        if cursor >= end:
            break
    if cursor < end:
        pieces.append((cursor, end))
    return [(a, b) for a, b in pieces if a < b]


class ScriptedLocalQueue:
    """Stand-in for the caller's existing local shard queue.

    Provides the per-receipt fixed slot, strictly increasing u64 delivery
    number and declared total length metadata, plus a fixed script of
    fragments handed to the receiver in order.
    """

    def __init__(self):
        self.metadata = {}
        self._last_id = {}
        self.schedule = []

    def register(self, slot, delivery_id, total_length):
        if not 0 <= slot < 4:
            raise ValueError('slot out of range')
        if not 0 <= delivery_id <= (1 << 64) - 1:
            raise ValueError('delivery id out of u64')
        last = self._last_id.get(slot)
        if last is not None and delivery_id <= last:
            raise ValueError('delivery ids within a slot must strictly increase')
        self._last_id[slot] = delivery_id
        self.metadata[(slot, delivery_id)] = total_length

    def set_schedule(self, fragments):
        self.schedule = list(fragments)

    def __iter__(self):
        return iter(self.schedule)


def build_big_arrival(big_sender):
    """Fixed out-of-order big-fragment events with the prescribed byte holes."""
    grid = big_sender.fragments()
    groups = {}
    for index, fragment in enumerate(grid):
        pieces = complement_ranges(fragment.offset, fragment.end, WITHHELD)
        groups[index] = [
            Fragment(BIG_SLOT, DELIVERY_ID, start, big_sender.frame[start:end])
            for start, end in pieces
        ]
    order = sorted(range(len(grid)),
                    key=lambda index: bit_reversal(index, BIT_REVERSAL_BITS))
    events = [event for index in order for event in groups[index]]
    return events, grid


def build_schedule(big_events, small_senders):
    """Interleave four slots in deterministic waves plus fixed resends/late."""
    small_events = {}
    for slot in SMALL_SLOTS:
        grid = small_senders[slot].fragments()
        small_events[slot] = [grid[index] for index in SMALL_ORDERS[slot]]

    schedule = []
    duplicate_after_wave = {
        1: [small_events[1][0]],       # identical repeat of an active slot-1 piece
        4: [big_events[1]],            # identical repeat of an active big piece
    }
    waves = max(len(big_events), max(len(events) for events in small_events.values()))
    for wave in range(waves):
        if wave < len(big_events):
            schedule.append(big_events[wave])
        for slot in SMALL_SLOTS:
            events = small_events[slot]
            if wave < len(events):
                schedule.append(events[wave])
        schedule.extend(duplicate_after_wave.get(wave, ()))
    # Queue redelivery of a fragment belonging to an already ended small slot.
    schedule.append(small_events[1][1])
    return schedule, small_events


def run_control_full_resend(big):
    """Control group: one request for the whole frame, carrying all 65,535."""
    receiver = ShardReceiver()
    sender = ShardSender(big, slot=3, delivery_id=DELIVERY_ID, max_payload=BIG_MTU)
    receiver.open_delivery(3, DELIVERY_ID, len(big))
    request = RetransmitRequest(3, DELIVERY_ID, ((0, len(big)),))
    fragments = sender.resend(request)
    carried = sum(len(fragment.data) for fragment in fragments)
    statuses = Counter()
    for fragment in fragments:
        result = receiver.receive_fragment(fragment)
        statuses[result.status] += 1
        if result.rejected:
            raise AssertionError(f'control rejected: {result.rejection}')
    deliveries = receiver.poll_deliveries()
    assert len(deliveries) == 1 and deliveries[0].frame == big
    assert receiver.storage_bytes == 0
    return {
        'requests': 1,
        'repair_bytes': carried,
        'repair_fragments': len(fragments),
        'statuses': dict(statuses),
    }


def run_fixed_round():
    """Execute one complete fixed round; return metrics and raise on breach."""
    big = build_big_frame()
    small_frames = (GOLD, GOLD, GOLD)

    deliveries = []
    receiver = ShardReceiver(on_delivery=deliveries.append)
    queue = ScriptedLocalQueue()

    big_sender = ShardSender(big, slot=BIG_SLOT, delivery_id=DELIVERY_ID,
                             max_payload=BIG_MTU)
    small_senders = {
        slot: ShardSender(small_frames[index], slot=slot, delivery_id=DELIVERY_ID,
                          max_payload=SMALL_MTU)
        for index, slot in enumerate(SMALL_SLOTS)
    }

    receipts = [(BIG_SLOT, DELIVERY_ID, len(big)),
                *[(slot, DELIVERY_ID, len(GOLD)) for slot in SMALL_SLOTS]]
    for slot, delivery_id, length in receipts:
        queue.register(slot, delivery_id, length)
        receiver.open_delivery(slot, delivery_id, length)

    sampled_peak = receiver.storage_bytes

    big_events, _grid = build_big_arrival(big_sender)
    schedule, _small_events = build_schedule(big_events, small_senders)
    queue.set_schedule(schedule)

    statuses = Counter()
    for fragment in queue:
        result = receiver.receive_fragment(fragment)
        statuses[result.status] += 1
        sampled_peak = max(sampled_peak, receiver.storage_bytes)
        if result.rejected:
            raise AssertionError(
                f'unexpected rejection slot={fragment.slot} id={fragment.delivery_id}: '
                f'{result.rejection.category} at {result.rejection.offset}')

    # The three small receipts must already be delivered, big must not be.
    order_slots = [delivery.slot for delivery in deliveries]
    assert order_slots == list(SMALL_SLOTS), order_slots
    assert all(delivery.slot != BIG_SLOT for delivery in deliveries)

    # Repair phase: requests come only from the receiver; the sender consumes.
    requests = 0
    repair_bytes = 0
    repair_fragments = 0
    request_log = []
    for _ in range(16):
        answer = receiver.repair_request(BIG_SLOT, DELIVERY_ID)
        if answer.ended:
            break
        request = answer.request
        requests += 1
        request_log.append([list(interval) for interval in request.intervals])
        resent = big_sender.resend(request)
        for fragment in resent:
            repair_fragments += 1
            repair_bytes += len(fragment.data)
            result = receiver.receive_fragment(fragment)
            statuses[result.status] += 1
            sampled_peak = max(sampled_peak, receiver.storage_bytes)
            if result.rejected:
                raise AssertionError(
                    f'repair rejection: {result.rejection.category} '
                    f'at {result.rejection.offset}')
    else:  # pragma: no cover - bounded loop guard
        raise AssertionError('repair loop did not converge')

    final_answer = receiver.repair_request(BIG_SLOT, DELIVERY_ID)
    assert final_answer.ended

    assert len(deliveries) == 4, [d.slot for d in deliveries]
    order_slots = [delivery.slot for delivery in deliveries]
    assert order_slots == [*SMALL_SLOTS, BIG_SLOT], order_slots
    big_delivery = next(delivery for delivery in deliveries if delivery.slot == BIG_SLOT)
    small_deliveries = [delivery for delivery in deliveries if delivery.slot in SMALL_SLOTS]

    # Byte-for-byte golden comparison and semantic object comparison.
    for delivery in small_deliveries:
        assert delivery.frame == GOLD
        assert object_tuple(delivery.message) == GOLD_OBJECT
        assert encode(delivery.message, compressed=True) == GOLD
        assert hashlib.sha256(delivery.frame).hexdigest() == hashlib.sha256(GOLD).hexdigest()
    assert big_delivery.frame == big
    independent_check_big(big, big_delivery.message)
    assert encode(big_delivery.message, compressed=True) == big

    # Resource and protocol invariants.
    assert receiver.storage_bytes == 0
    assert receiver.storage_peak == STORAGE_CEILING
    assert sampled_peak == STORAGE_CEILING
    assert requests <= MAX_REQUESTS, requests
    assert repair_bytes <= MAX_REPAIR_BYTES, repair_bytes
    assert statuses['rejected'] == 0, dict(statuses)
    assert statuses['stale'] >= 1  # late fragment of an ended small slot
    assert statuses['duplicate'] >= 2  # deterministic identical resends

    control = run_control_full_resend(big)
    assert control['repair_bytes'] == len(big) == 65_535

    return {
        'requests': requests,
        'repair_bytes': repair_bytes,
        'repair_fragments': repair_fragments,
        'storage_peak': receiver.storage_peak,
        'sampled_storage_peak': sampled_peak,
        'schedule_events': len(schedule),
        'big_arrival_events': len(big_events),
        'outcome_counts': dict(statuses),
        'delivery_order': order_slots,
        'deliveries': [
            {'slot': d.slot, 'delivery_id': d.delivery_id, 'bytes': len(d.frame),
             'sha256': hashlib.sha256(d.frame).hexdigest()}
            for d in deliveries
        ],
        'repair_request_intervals': request_log,
        'withheld_ranges': [list(r) for r in WITHHELD],
        'control_full_resend': control,
        'fixtures': {'big_bytes': len(big), 'small_bytes': len(GOLD),
                     'small_copies': 3, 'big_mtu': BIG_MTU, 'small_mtu': SMALL_MTU},
    }

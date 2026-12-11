import unittest
from collections import Counter

from oracle import GOLD, GOLD_OBJECT, RAW, frame, little
from suffix_name_messages import (
    FormatError,
    Message,
    Question,
    Record,
    encode,
)
from suffix_name_messages.shards import (
    MAX_FRAGMENT_CAP,
    STORAGE_LIMIT,
    Fragment,
    ReceiveResult,
    RepairAnswer,
    RetransmitRequest,
    ShardProtocolError,
    ShardReceiver,
    ShardSender,
    ShardSpaceRetry,
    SlotBusy,
    validate_exact_frame,
)
import shard_scenario as scenario


def pointer(offset):
    return b'\x80' + little(offset)


def object_tuple(message):
    return (
        tuple((item.name, item.type) for item in message.questions),
        tuple((item.owner, item.type, item.payload) for item in message.records),
    )


def one_shot_receiver(frame, *, slot=0, delivery_id=1, storage_limit=STORAGE_LIMIT):
    """Open one delivery and feed the whole frame as a single fragment."""
    receiver = ShardReceiver(storage_limit=storage_limit)
    receiver.open_delivery(slot, delivery_id, len(frame))
    result = receiver.receive_fragment(Fragment(slot, delivery_id, 0, frame))
    return receiver, result


class SenderTests(unittest.TestCase):
    def test_accepts_golden_big_and_raw_and_preserves_bytes(self):
        big = scenario.build_big_frame()
        expected_records = {GOLD: 1, RAW: 1, big: 16}
        for data in (GOLD, big, RAW):
            with self.subTest(magic=data[:4]):
                sender = ShardSender(data, slot=0, delivery_id=1, max_payload=64)
                self.assertEqual(sender.frame, data)
                self.assertEqual(len(sender.message.records), expected_records[data])
        gold_sender = ShardSender(GOLD, slot=1, delivery_id=7, max_payload=1)
        frags = gold_sender.fragments()
        self.assertEqual(len(frags), len(GOLD))  # cap 1 -> one byte per fragment
        self.assertEqual([f.offset for f in frags], list(range(len(GOLD))))
        self.assertTrue(all(len(f.data) == 1 for f in frags))
        self.assertEqual(b''.join(f.data for f in frags), GOLD)
        self.assertTrue(all(f.slot == 1 and f.delivery_id == 7 for f in frags))

    def test_cap_bounds_and_chunk_sizes(self):
        with self.assertRaises(ShardProtocolError):
            ShardSender(GOLD, slot=0, delivery_id=1, max_payload=0)
        with self.assertRaises(ShardProtocolError):
            ShardSender(GOLD, slot=0, delivery_id=1, max_payload=MAX_FRAGMENT_CAP + 1)
        for cap in (1, 2, 13, 43, 2048):
            sender = ShardSender(GOLD, slot=0, delivery_id=1, max_payload=cap)
            frags = sender.fragments()
            self.assertTrue(all(1 <= len(f.data) <= cap for f in frags))
            reconstructed = bytearray()
            cursor = 0
            for f in frags:
                self.assertEqual(f.offset, cursor)
                reconstructed.extend(f.data)
                cursor += len(f.data)
            self.assertEqual(bytes(reconstructed), GOLD)
        with self.assertRaises(ShardProtocolError):
            ShardSender(GOLD, slot=4, delivery_id=1, max_payload=64)
        with self.assertRaises(ShardProtocolError):
            ShardSender(GOLD, slot=0, delivery_id=1 << 64, max_payload=64)

    def test_sender_requires_exactly_one_legal_frame(self):
        bad_inputs = (
            GOLD + b'\x00',                 # trailing byte -> declared length mismatch
            GOLD[:-1],                      # truncated relative to declared length
            b'BAD!' + GOLD[4:],            # bad magic
            frame(b'', version=2),          # bad version
            frame(b'', length=65536),       # declared length out of range
            GOLD[:12],                      # shorter than the 13-byte header
        )
        for data in bad_inputs:
            with self.subTest(length=len(data)):
                with self.assertRaises(FormatError) as caught:
                    ShardSender(data, slot=0, delivery_id=1, max_payload=64)
                self.assertIn(caught.exception.category,
                              {'magic', 'version', 'frame_length'})
        # A legal non-canonical SNM1 representation (all literal names under
        # the SNM1 magic; the canonical encoder would compress it) is kept.
        names = (((b'a',), 0), ((b'a',), 0), ((b'Lab',), 0),
                 ((b'Lab',), 0), ((b'Lab',), 0))
        body = b''.join(scenario_object_literal(name) + little(kind)
                        for name, kind in names)
        non_canonical = frame(body, 5)
        self.assertEqual(non_canonical[:4], b'SNM1')
        sender = ShardSender(non_canonical, slot=0, delivery_id=1, max_payload=7)
        self.assertEqual(sender.frame, non_canonical)  # no re-encoding
        pieces = {f.offset: f.data for f in sender.fragments()}
        rebuilt = b''.join(pieces[start] for start in sorted(pieces))
        self.assertEqual(rebuilt, non_canonical)
        message = validate_exact_frame(non_canonical)
        self.assertEqual(object_tuple(message), object_tuple(_decode_one(non_canonical)))


def scenario_object_literal(name):
    from oracle import literal
    return literal(name)


def _decode_one(data, compressed=True):
    from suffix_name_messages import Decoder
    got = []
    decoder = Decoder(got.append, compressed=compressed)
    decoder.feed(data)
    decoder.finish()
    return got[0]


class ReceiverOpenTests(unittest.TestCase):
    def test_four_slots_and_identity_validation(self):
        receiver = ShardReceiver()
        for slot in range(4):
            receiver.open_delivery(slot, 1, len(GOLD))
        self.assertEqual(len(receiver.active()), 4)
        self.assertEqual(receiver.storage_bytes, 4 * len(GOLD))
        with self.assertRaises(ShardProtocolError):
            receiver.open_delivery(4, 2, len(GOLD))
        with self.assertRaises(ShardProtocolError):
            receiver.open_delivery(0, -1, len(GOLD))
        with self.assertRaises(ShardProtocolError):
            receiver.open_delivery(0, 1, 16)     # below 17
        with self.assertRaises(ShardProtocolError):
            receiver.open_delivery(0, 1, 65536)  # above 65535

    def test_slot_busy_is_definite_and_does_not_change_state(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        with self.assertRaises(SlotBusy):
            receiver.open_delivery(0, 2, len(GOLD))
        state = receiver.active()
        self.assertEqual(state, [(0, 1, len(GOLD), len(GOLD))])
        self.assertEqual(receiver.storage_bytes, len(GOLD))

    def test_space_retry_is_retryable_and_preserves_other_bytes(self):
        receiver = ShardReceiver(storage_limit=200)
        receiver.open_delivery(0, 1, 100)
        with self.assertRaises(ShardSpaceRetry) as caught:
            receiver.open_delivery(1, 1, 101)
        self.assertTrue(caught.exception.retryable)
        # Existing reservation and its (future) bytes are untouched.
        self.assertEqual(receiver.active(), [(0, 1, 100, 100)])
        self.assertEqual(receiver.storage_bytes, 100)
        self.assertTrue(receiver.cancel(0))
        self.assertEqual(receiver.storage_bytes, 0)
        receiver.open_delivery(1, 2, 200)  # exactly the freed budget
        self.assertEqual(receiver.storage_peak, 200)

    def test_ended_id_cannot_be_reopened_with_same_number(self):
        receiver, result = one_shot_receiver(GOLD)
        self.assertEqual(result.status, 'delivered')
        with self.assertRaises(ShardProtocolError):
            receiver.open_delivery(0, 1, len(GOLD))
        receiver.open_delivery(0, 2, len(GOLD))  # higher id is the recovery path


class DeliveryTests(unittest.TestCase):
    def test_out_of_order_fragments_deliver_once_and_match_golden(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        sender = ShardSender(GOLD, slot=0, delivery_id=1, max_payload=7)
        frags = sender.fragments()
        order = [3, 0, 5, 1, 6, 2, 4]  # fixed permutation of the 7 pieces
        self.assertEqual(sorted(order), list(range(len(frags))))
        results = []
        for index in order:
            results.append(receiver.receive_fragment(frags[index]))
        self.assertEqual([r.status for r in results if r.status != 'stored'],
                         ['delivered'])
        deliveries = receiver.poll_deliveries()
        self.assertEqual(len(deliveries), 1)
        delivery = deliveries[0]
        self.assertEqual(delivery.frame, GOLD)
        self.assertEqual(object_tuple(delivery.message), GOLD_OBJECT)
        self.assertEqual(encode(delivery.message), GOLD)
        self.assertEqual(receiver.storage_bytes, 0)
        # The delivered identity is finished: re-asking yields ended.
        answer = receiver.repair_request(0, 1)
        self.assertIsInstance(answer, RepairAnswer)
        self.assertTrue(answer.ended)
        # A repeated whole frame afterwards is stale and does not redeliver.
        stale = receiver.receive_fragment(Fragment(0, 1, 0, GOLD))
        self.assertEqual(stale.status, 'stale')
        self.assertEqual(receiver.poll_deliveries(), [])

    def test_independent_raw_representation_through_shards(self):
        # RAW is the independent oracle's literal SNR1 rendering of the same
        # object as the README's compressed GOLD frame.
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(RAW))
        sender = ShardSender(RAW, slot=0, delivery_id=1, max_payload=11)
        frags = sender.fragments()
        for fragment in reversed(frags):  # fully reversed arrival
            result = receiver.receive_fragment(fragment)
            self.assertNotEqual(result.status, 'rejected', result.rejection)
        delivery = receiver.poll_deliveries()
        self.assertEqual(len(delivery), 1)
        self.assertEqual(delivery[0].frame, RAW)
        self.assertEqual(object_tuple(delivery[0].message), GOLD_OBJECT)

    def test_identical_overlap_repeats_are_accepted_and_do_not_grow_storage(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        receiver.receive_fragment(Fragment(0, 1, 0, GOLD[:20]))
        peak = receiver.storage_bytes
        for _ in range(50):
            result = receiver.receive_fragment(Fragment(0, 1, 5, GOLD[5:20]))
            self.assertEqual(result.status, 'duplicate')
        self.assertEqual(receiver.storage_bytes, peak)  # no duplicate copies
        result = receiver.receive_fragment(Fragment(0, 1, 20, GOLD[20:]))
        self.assertEqual(result.status, 'delivered')
        self.assertEqual(receiver.poll_deliveries()[0].frame, GOLD)

    def test_conflicting_overlap_rejects_delivery_and_frees_slot(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        receiver.receive_fragment(Fragment(0, 1, 0, GOLD[:20]))
        bad = bytearray(GOLD)
        bad[10] ^= 0xFF  # same range, different content (CRC would also fail later)
        result = receiver.receive_fragment(Fragment(0, 1, 5, bytes(bad[5:25])))
        self.assertEqual(result.status, 'rejected')
        self.assertEqual(result.rejection.category, 'overlap_conflict')
        self.assertEqual(result.rejection.offset, 10)
        self.assertEqual(receiver.active(), [])
        self.assertEqual(receiver.storage_bytes, 0)
        # Other slots keep working.
        receiver.open_delivery(1, 1, len(GOLD))
        ok = receiver.receive_fragment(Fragment(1, 1, 0, GOLD))
        self.assertEqual(ok.status, 'delivered')
        # Same slot retries with a higher delivery id.
        receiver.open_delivery(0, 2, len(GOLD))
        ok = receiver.receive_fragment(Fragment(0, 2, 0, GOLD))
        self.assertEqual(ok.status, 'delivered')
        self.assertEqual([d.slot for d in receiver.poll_deliveries()], [1, 0])

    def test_range_crossing_boundary_rejects(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, 43)
        result = receiver.receive_fragment(Fragment(0, 1, 40, GOLD[40:]))  # [40,43) ok
        self.assertEqual(result.status, 'stored')
        result = receiver.receive_fragment(Fragment(0, 1, 41, b'\x00\x00\x00'))  # to 44
        self.assertEqual(result.status, 'rejected')
        self.assertEqual(result.rejection.category, 'fragment_bounds')
        self.assertEqual(result.rejection.offset, 43)
        self.assertEqual(receiver.active(), [])

    def test_late_fragment_for_ended_delivery_ignored_against_active_one(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        receiver.receive_fragment(Fragment(0, 1, 0, GOLD))  # id 1 delivered
        self.assertEqual(len(receiver.poll_deliveries()), 1)
        receiver.open_delivery(0, 2, len(GOLD))             # current delivery
        # A stale id-1 fragment with deliberately conflicting bytes is still
        # ignored by identity and must not touch delivery 2.
        stale = receiver.receive_fragment(Fragment(0, 1, 0, b'\xff' * 43))
        self.assertEqual(stale.status, 'stale')
        current = receiver.receive_fragment(Fragment(0, 2, 0, GOLD))
        self.assertEqual(current.status, 'delivered')
        deliveries = receiver.poll_deliveries()
        self.assertEqual(len(deliveries), 1)
        self.assertEqual((deliveries[0].slot, deliveries[0].delivery_id), (0, 2))

    def test_cancel_releases_and_allows_higher_id(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        receiver.receive_fragment(Fragment(0, 1, 0, GOLD[:10]))
        self.assertTrue(receiver.cancel(0, 1))
        self.assertEqual(receiver.storage_bytes, 0)
        self.assertTrue(receiver.repair_request(0, 1).ended)
        self.assertFalse(receiver.cancel(0))
        receiver.open_delivery(0, 2, len(GOLD))
        result = receiver.receive_fragment(Fragment(0, 2, 0, GOLD))
        self.assertEqual(result.status, 'delivered')


class V1ValidationTests(unittest.TestCase):
    def _assert_rejected(self, data, category, offset):
        receiver, result = one_shot_receiver(data)
        self.assertEqual(result.status, 'rejected', result)
        self.assertEqual(result.rejection.category, category)
        self.assertEqual(result.rejection.offset, offset)
        self.assertEqual(receiver.storage_bytes, 0)
        self.assertEqual(receiver.poll_deliveries(), [])

    def test_crc_failure_reports_crc_field(self):
        bad = GOLD[:-1] + bytes([GOLD[-1] ^ 0x01])
        self._assert_rejected(bad, 'crc', len(GOLD) - 4)

    def test_illegal_pointer_with_correct_crc(self):
        for target, expected_offset in ((0, 24), (12, 24), (14, 24), (65535, 24)):
            body = GOLD_BODY_PREFIX + pointer(target) + GOLD_BODY_SUFFIX
            data = frame(body, 2, 1)  # frame() recomputes a correct CRC
            self._assert_rejected(data, 'pointer', expected_offset)

    def test_nested_name_and_expansion_overrun(self):
        owner_type = b'\0\x01\0'
        nested_bounds = frame(owner_type + little(2) + b'\x01x' + b'\0\x02\0\0\0', nr=2)
        self._assert_rejected(nested_bounds, 'name_bounds', 20)
        nested_length = frame(owner_type + little(2) + b'\0\0', nr=1)
        self._assert_rejected(nested_length, 'nested_length', 19)
        name = (b'x' * 63,) * 3 + (b'y' * 61,)
        question = scenario_object_literal(name) + b'\0\0'
        nested = pointer(13) + b'\x01\0\x03\0' + pointer(13)
        over = frame(question * 128 + nested * 128, 128, 128)
        receiver, result = one_shot_receiver(over)
        self.assertEqual(result.status, 'rejected')
        self.assertEqual(result.rejection.category, 'expanded_limit')

    def test_header_errors_keep_original_offsets(self):
        self._assert_rejected(b'BAD!' + GOLD[4:], 'magic', 0)
        self._assert_rejected(frame(GOLD_BODY, 2, 1, version=2), 'version', 4)


GOLD_BODY = bytes.fromhex('01 78 03 4c6162 00 0200 01 79 80 0f00 0300 80 0d00 0100 0300 80 0f00')
# Replace the pointer at frame offset 24 (body offset 11): the 3-byte
# sequence 80 <u16> lives at body[11:14].
GOLD_BODY_PREFIX = GOLD_BODY[:11]
GOLD_BODY_SUFFIX = GOLD_BODY[14:]


class RepairRequestTests(unittest.TestCase):
    def test_request_shape_validation(self):
        RetransmitRequest(0, 1, ((0, 10), (20, 30)))
        RetransmitRequest(0, 1, ((0, 10),))  # one interval is fine
        bad_requests = [
            ((0, 10), (20, 30), (40, 50)),   # more than two
            ((10, 10),),                      # empty
            ((10, 5),),                       # reversed
            ((0, 20), (15, 30)),              # overlapping
            ((0, 20), (20, 30)),              # adjacent is allowed
        ]
        for intervals in bad_requests[:-1]:
            with self.assertRaises(ShardProtocolError):
                RetransmitRequest(0, 1, intervals)
        # Adjacent half-open intervals are non-overlapping and accepted.
        self.assertEqual(RetransmitRequest(0, 1, bad_requests[-1]).intervals,
                         ((0, 20), (20, 30)))

    def test_sender_rejects_identity_and_bounds_before_emitting(self):
        sender = ShardSender(GOLD, slot=0, delivery_id=1, max_payload=8)
        wrong_identity = RetransmitRequest(slot=1, delivery_id=1, intervals=((0, 10),))
        with self.assertRaises(ShardProtocolError):
            sender.resend(wrong_identity)
        wrong_id = RetransmitRequest(slot=0, delivery_id=2, intervals=((0, 10),))
        with self.assertRaises(ShardProtocolError):
            sender.resend(wrong_id)
        out_of_bounds = RetransmitRequest(0, 1, ((0, 999),))
        with self.assertRaises(FormatError) as caught:
            sender.resend(out_of_bounds)
        self.assertEqual(caught.exception.category, 'interval_bounds')
        self.assertIsNone(caught.exception.__cause__)

    def test_gap_repair_via_receiver_request_then_sender(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        sender = ShardSender(GOLD, slot=0, delivery_id=1, max_payload=8)
        frags = sender.fragments()  # boundaries 0,8,16,24,32,40,43
        missing = frags[3]          # [24,32)
        for fragment in frags:
            if fragment is not missing:
                result = receiver.receive_fragment(fragment)
                self.assertNotEqual(result.status, 'rejected')
        answer = receiver.repair_request(0, 1)
        self.assertEqual(answer.status, 'request')
        self.assertEqual(answer.request.intervals, ((24, 32),))
        resent = sender.resend(answer.request)
        self.assertEqual(sum(len(f.data) for f in resent), 8)
        for fragment in resent:
            result = receiver.receive_fragment(fragment)
            self.assertNotEqual(result.status, 'rejected')
        delivery = receiver.poll_deliveries()
        self.assertEqual(len(delivery), 1)
        self.assertEqual(delivery[0].frame, GOLD)
        self.assertTrue(receiver.repair_request(0, 1).ended)

    def test_request_intervals_may_include_received_bytes(self):
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(GOLD))
        receiver.receive_fragment(Fragment(0, 1, 0, GOLD[:24]))
        receiver.receive_fragment(Fragment(0, 1, 32, GOLD[32:]))
        # Receiver's own planner would ask only for [24,32); a caller may
        # instead issue a wider interval that covers received bytes too.
        request = RetransmitRequest(0, 1, ((20, 40),))
        sender = ShardSender(GOLD, slot=0, delivery_id=1, max_payload=12)
        resent = sender.resend(request)
        carried = sum(len(f.data) for f in resent)
        self.assertEqual(carried, 20)
        self.assertTrue(all(len(f.data) <= 12 for f in resent))
        for fragment in resent:
            result = receiver.receive_fragment(fragment)
            self.assertNotEqual(result.status, 'rejected', result.rejection)
        self.assertEqual(receiver.poll_deliveries()[0].frame, GOLD)

    def test_planner_covers_five_holes_in_three_requests(self):
        frame = RAW  # 51 bytes, valid SNR1 object equal to GOLD_OBJECT
        missing_offsets = {5, 20, 30, 40, 50}
        receiver = ShardReceiver()
        receiver.open_delivery(0, 1, len(frame))
        sender = ShardSender(frame, slot=0, delivery_id=1, max_payload=1)
        for fragment in sender.fragments():
            if fragment.offset not in missing_offsets:
                receiver.receive_fragment(fragment)
        requests = 0
        carried = 0
        for _ in range(10):
            answer = receiver.repair_request(0, 1)
            if answer.ended:
                break
            requests += 1
            intervals = answer.request.intervals
            self.assertTrue(1 <= len(intervals) <= 2)
            for a, b in intervals:
                self.assertGreater(b, a)
            for fragment in sender.resend(answer.request):
                carried += len(fragment.data)
                result = receiver.receive_fragment(fragment)
                self.assertNotEqual(result.status, 'rejected', result.rejection)
        self.assertEqual(requests, 3)
        self.assertEqual(carried, len(missing_offsets))  # exact byte repair
        delivery = receiver.poll_deliveries()
        self.assertEqual(len(delivery), 1)
        self.assertEqual(delivery[0].frame, frame)


class FixedScenarioTests(unittest.TestCase):
    def test_acceptance_round_meets_all_thresholds_and_ordering(self):
        metrics = scenario.run_fixed_round()
        self.assertLessEqual(metrics['requests'], scenario.MAX_REQUESTS)
        self.assertLessEqual(metrics['repair_bytes'], scenario.MAX_REPAIR_BYTES)
        self.assertLessEqual(metrics['storage_peak'], scenario.STORAGE_CEILING)
        self.assertEqual(metrics['requests'], 2)
        self.assertEqual(metrics['repair_bytes'], 15)
        self.assertEqual(metrics['storage_peak'], 65_664)
        self.assertEqual(metrics['delivery_order'], [1, 2, 3, 0])
        self.assertEqual(metrics['repair_request_intervals'],
                         [[[0, 13], [113, 114]], [[314, 315]]])
        self.assertEqual(metrics['control_full_resend']['repair_bytes'], 65_535)
        counts = Counter(metrics['outcome_counts'])
        self.assertEqual(counts['rejected'], 0)
        self.assertGreaterEqual(counts['duplicate'], 2)
        self.assertGreaterEqual(counts['stale'], 1)
        # Every delivered object was checked against golden/independent oracle
        # inside the round; re-verify the reported hashes are stable.
        for entry in metrics['deliveries']:
            self.assertEqual(len(entry['sha256']), 64)

    def test_round_is_deterministic(self):
        first = scenario.run_fixed_round()
        second = scenario.run_fixed_round()
        keys = ('requests', 'repair_bytes', 'repair_fragments', 'storage_peak',
                'schedule_events', 'big_arrival_events', 'delivery_order',
                'repair_request_intervals', 'outcome_counts')
        for key in keys:
            self.assertEqual(first[key], second[key], key)


if __name__ == '__main__':
    unittest.main()

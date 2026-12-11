"""Fixed 61,535-byte receipt samples and the metered worker entry point.

The fixture is built without the production codec: header fields, payloads and
the CRC are assembled directly from the v1 wire layout.  The worker is launched
as a fresh process per round by ``test_receipt_budget``; it constructs one
receiver, delivers the valid sample (checked against an independently built
expected object) and then presents the malformed sample while counting the
bytes the source actually returned.

    python -B tests/receipt_sample_worker.py <sample-dir>

``<sample-dir>`` must contain ``good.snm`` and ``bad.snm``.
"""
import json
import os
from pathlib import Path
import sys
import zlib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from suffix_name_messages import FormatError  # noqa: E402
from suffix_name_messages.receipts import ReceiptReceiver  # noqa: E402

SAMPLE_SIZE = 61535
QUESTION_NAME = ((), 0)
RECORD_COUNT = 15
RECORD_TYPE = 2
PAYLOAD = bytes(range(256)) * 16


def _frame(body, questions, records):
    content = (b'SNM1\x01' + (len(body) + 17).to_bytes(4, 'little')
               + questions.to_bytes(2, 'little') + records.to_bytes(2, 'little') + body)
    return content + zlib.crc32(content).to_bytes(4, 'little')


def expected_object():
    """The expected message, built independently of the production decoder."""
    questions = (QUESTION_NAME,)
    records = tuple(((), RECORD_TYPE, PAYLOAD) for _ in range(RECORD_COUNT))
    return questions, records


def object_tuple(message):
    return (tuple((item.name, item.type) for item in message.questions),
            tuple((item.owner, item.type, item.payload) for item in message.records))


def samples():
    """Return ``(good, bad)`` where bad only replaces the root terminator."""
    body = b'\x00' + b'\x00\x00'  # root question name, type 0
    for _ in range(RECORD_COUNT):
        body += b'\x00' + RECORD_TYPE.to_bytes(2, 'little') + len(PAYLOAD).to_bytes(2, 'little') + PAYLOAD
    good = _frame(body, 1, RECORD_COUNT)
    malformed = b'\x40' + body[1:]
    bad = _frame(malformed, 1, RECORD_COUNT)
    assert len(good) == len(bad) == SAMPLE_SIZE
    return good, bad


def write_samples(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    good, bad = samples()
    (directory / 'good.snm').write_bytes(good)
    (directory / 'bad.snm').write_bytes(bad)
    return good, bad


class MeteredSource:
    """Forward-only source that records every byte actually returned."""

    def __init__(self, data):
        self.data = memoryview(data)
        self.pos = 0
        self.returned = 0
        self.cancelled = False

    @property
    def size(self):
        return len(self.data)

    def read(self, size):
        chunk = bytes(self.data[self.pos:self.pos + size])
        self.pos += len(chunk)
        self.returned += len(chunk)
        return chunk

    def cancel(self):
        self.cancelled = True


def run_round(directory):
    directory = Path(directory)
    good = MeteredSource((directory / 'good.snm').read_bytes())
    bad = MeteredSource((directory / 'bad.snm').read_bytes())
    delivered = []
    receiver = ReceiptReceiver(delivered.append)
    receiver.receive(good)
    if len(delivered) != 1 or object_tuple(delivered[0]) != expected_object():
        raise SystemExit('valid sample was not delivered as expected')
    if good.cancelled:
        raise SystemExit('valid sample must not be cancelled')
    result = dict(
        good_delivered=True,
        good_bytes=good.returned,
        good_size=good.size,
        bad_category=None,
        bad_offset=None,
        bad_bytes=None,
        bad_cancelled=False,
        bad_delivered=0,
    )
    try:
        receiver.receive(bad)
    except FormatError as error:
        result['bad_category'] = error.category
        result['bad_offset'] = error.offset
    else:
        raise SystemExit('malformed sample was accepted')
    result['bad_bytes'] = bad.returned
    result['bad_cancelled'] = bad.cancelled
    if not bad.cancelled:
        raise SystemExit('malformed sample did not cancel its source')
    if result['bad_bytes'] > 256:
        raise SystemExit(f"malformed sample consumed {result['bad_bytes']} bytes")
    if result['bad_delivered'] != 0:
        raise SystemExit('malformed sample reached the directory handler')
    return result


def main(argv):
    if len(argv) != 2:
        raise SystemExit('usage: receipt_sample_worker.py <sample-dir>')
    print(json.dumps(run_round(argv[1]), sort_keys=True), flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))

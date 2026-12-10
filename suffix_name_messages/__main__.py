import argparse
import json
import os
import select
import sys

from .codec import FormatError
from .files import run


def _test_barrier():
    # Opt-in inherited pipes. Normal invocations have no barrier.
    configuration = os.environ.get('SNM_TEST_BEFORE_REPLACE')
    if configuration is None:
        return None
    try:
        notify, release = map(int, configuration.split(','))
        if min(notify, release) < 3 or notify == release:
            raise ValueError('expected two inherited descriptors')
        os.set_blocking(notify, False)
    except (ValueError, OSError) as error:
        raise FormatError('test_barrier', 0) from error

    def wait():
        os.write(notify, b'R')
        if not select.select([release], [], [], 15)[0] or os.read(release, 1) != b'G':
            raise OSError('publication barrier expired')

    return wait


def _frame_limit(value):
    try:
        limit = int(value, 10)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError(
            'frame limit must be an integer between 17 and 65535') from error
    if not 17 <= limit <= 65535:
        raise argparse.ArgumentTypeError(
            'frame limit must be between 17 and 65535 bytes (header and CRC included)')
    return limit


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python3 -m suffix_name_messages')
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('encode', 'decode', 'verify'):
        command = commands.add_parser(action)
        command.add_argument('input')
        if action != 'verify':
            command.add_argument('-o', '--output', required=True)

    batch = commands.add_parser(
        'batch', aliases=('split', 'segment'),
        help='split each SNM1 message into minimum-count canonical frames '
             'bounded by --frame-limit')
    batch.add_argument('input', help='SNM1 file, or - for readable-once stdin')
    batch.add_argument('-o', '--output', required=True, help='destination file')
    batch.add_argument('--frame-limit', '--frame_limit', '--limit', '--max-frame',
                       '--max_frame', '--max-frame-bytes', '--max-bytes', '-l', '-L',
                       dest='frame_limit', type=_frame_limit, required=True,
                       help='maximum wire size per output frame in bytes, '
                            'including the 13-byte header and 4-byte CRC '
                            '(17..65535); a frame exactly at the limit is accepted')

    args = parser.parse_args(argv)
    action = {'split': 'batch', 'segment': 'batch'}.get(args.action, args.action)
    try:
        result = run(action, args.input, getattr(args, 'output', None),
                     before_replace=_test_barrier(),
                     frame_limit=getattr(args, 'frame_limit', None))
    except FormatError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

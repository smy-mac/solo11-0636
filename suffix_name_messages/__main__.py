import argparse
import json
import os
import select
import sys

from .codec import FormatError
from .files import run
from .repair import create_repair, restore_frames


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


def _parser():
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest='action', required=True)
    for action in ('encode', 'decode', 'verify'):
        command = commands.add_parser(action)
        command.add_argument('input')
        if action != 'verify':
            command.add_argument('-o', '--output', required=True)
    repair = commands.add_parser('repair')
    repair.add_argument('input')
    repair.add_argument('-o', '--output', required=True)
    restore = commands.add_parser('restore')
    restore.add_argument('repair')
    restore.add_argument('damaged')
    restore.add_argument('-i', '--index', type=int, action='append', required=True)
    restore.add_argument('-o', '--output', required=True)
    return parser


def _restore(args):
    replacements = restore_frames(args.repair, args.damaged, args.index)
    document = [dict(offset=item.offset, frame=item.frame.hex()) for item in replacements]
    try:
        with open(args.output, 'w', encoding='ascii') as output:
            json.dump(document, output, sort_keys=True)
            output.write('\n')
    except OSError as error:
        raise FormatError('output_io', 0) from error
    return dict(frames=len(document), input_bytes=sum(len(item.frame) for item in replacements),
                offsets=[item.offset for item in replacements])


def main():
    args = _parser().parse_args()
    try:
        if args.action == 'restore':
            result = _restore(args)
        elif args.action == 'repair':
            result = create_repair(args.input, args.output)
        else:
            result = run(args.action, args.input, getattr(args, 'output', None),
                         before_replace=_test_barrier())
    except FormatError as error:
        print(str(error), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

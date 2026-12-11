"""Convenience alias for :mod:`suffix_name_messages.shards`."""
from .shards import (
    MAX_FRAGMENT_CAP,
    MAX_REQUEST_INTERVALS,
    MIN_FRAGMENT_CAP,
    MIN_FRAME_LENGTH,
    SLOT_COUNT,
    STORAGE_LIMIT,
    Delivery,
    Fragment,
    ReceiveResult,
    RepairAnswer,
    RepairRequest,
    RetransmitRequest,
    ShardError,
    ShardFragment,
    ShardProtocolError,
    ShardReceiver,
    ShardSender,
    ShardSpaceRetry,
    SlotBusy,
    fragment_frame,
    validate_exact_frame,
)

__all__ = [
    'MAX_FRAGMENT_CAP', 'MAX_REQUEST_INTERVALS', 'MIN_FRAGMENT_CAP',
    'MIN_FRAME_LENGTH', 'SLOT_COUNT', 'STORAGE_LIMIT', 'Delivery', 'Fragment',
    'ReceiveResult', 'RepairAnswer', 'RepairRequest', 'RetransmitRequest',
    'ShardError', 'ShardFragment', 'ShardProtocolError', 'ShardReceiver',
    'ShardSender', 'ShardSpaceRetry', 'SlotBusy', 'fragment_frame',
    'validate_exact_frame',
]

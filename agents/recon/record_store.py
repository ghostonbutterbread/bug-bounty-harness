"""Merged recon records in bounded memory: one batch in memory, earlier ones in temporary files."""

from __future__ import annotations

import heapq
import pickle
import tempfile
from itertools import groupby
from typing import IO, Any, Callable, Iterator

# A record is about 2.4 KB in memory, so a full batch is about 120 MB.
BATCH_RECORDS = 50_000


class RecordStore:
    """Records by ``dedupe_key()``, read back in ``order``. The same key merges across batches."""

    def __init__(self, order: Callable[[Any], tuple[str, ...]]) -> None:
        self._key = lambda record: (order(record), record.dedupe_key())
        self._batch: dict[tuple[str, ...], Any] = {}
        self._written: list[IO[bytes]] = []

    def __bool__(self) -> bool:
        return bool(self._batch or self._written)

    def add(self, record: Any) -> Any:
        """Add or merge a record; returns the copy held in the current batch."""
        key = record.dedupe_key()
        held = self._batch.get(key)
        if held is not None:
            held.merge(record)
            return held
        if len(self._batch) >= BATCH_RECORDS:
            self._write_batch()
        self._batch[key] = record
        return record

    def __iter__(self) -> Iterator[Any]:
        """Every record. One loop at a time: the batches are read from their files."""
        batches = [self._read(handle) for handle in self._written]
        batches.append(iter(sorted(self._batch.values(), key=self._key)))
        # heapq.merge keeps the batch order for equal keys, so records merge in
        # the order they were seen.
        for _key, same in groupby(heapq.merge(*batches, key=self._key), key=self._key):
            record = next(same)
            for later in same:
                record.merge(later)
            yield record

    def _write_batch(self) -> None:
        handle = tempfile.TemporaryFile(prefix="bbh-recon-records-")  # has no name, so a killed run leaves nothing
        for record in sorted(self._batch.values(), key=self._key):
            pickle.dump(record, handle, pickle.HIGHEST_PROTOCOL)
        self._written.append(handle)
        self._batch.clear()

    @staticmethod
    def _read(handle: IO[bytes]) -> Iterator[Any]:
        handle.seek(0)
        while True:
            try:
                yield pickle.load(handle)
            except EOFError:
                return

"""Record the requests a scanner could not complete, so 'no findings' can't hide 'not tested'."""

from __future__ import annotations

import sys


class UntestedLog:
    """Mix into a scanner: ``self.untested`` lists each request that got no answer, and stderr names it."""

    @property
    def untested(self) -> list[str]:
        return self.__dict__.setdefault("_untested", [])

    def not_tested(self, what: str, why: BaseException | str) -> None:
        failed = isinstance(why, BaseException)
        entry = f"{what} ({type(why).__name__ if failed else why})"
        self.untested.append(entry)
        print(f"[{type(self).__name__}] not tested{', the request failed' if failed else ''}: {entry}", file=sys.stderr)

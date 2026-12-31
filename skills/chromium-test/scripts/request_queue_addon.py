"""What mitmdump loads (``-s``) to switch on the request queue in ``request_queue.py``.

mitmdump quits when a script it was given fails to load, which would take every new
browser down with it. So this file stays tiny and catches that: the proxy then runs
without the queue, and says so in its log and in ``request_queue.py status``.
"""

import sys
from pathlib import Path


class QueueUnavailable:
    """Stands in when the queue can't load, so the proxy still starts."""

    def __init__(self, reason):
        self.reason = f"off, requests are not paced: {reason}"

    def load(self, loader):
        loader.add_option("bbh_queue_lane", str, "", "Lane file written by the BBH proxy launcher.")

    def configure(self, updated):
        import json
        import os

        from mitmproxy import ctx

        print(f"bbh request queue {self.reason}", file=sys.stderr, flush=True)
        try:
            live = Path(ctx.options.bbh_queue_lane).with_suffix(".live")
            live.write_text(json.dumps({"queue": self.reason, "scope": "off", "pid": os.getpid()}))
        except (OSError, ValueError) as exc:
            print(f"bbh request queue: status not saved: {exc}", file=sys.stderr, flush=True)


SCRIPTS = str(Path(__file__).resolve().parent)
sys.path.insert(0, SCRIPTS)
try:
    from request_queue import RequestQueue

    addons = [RequestQueue()]
except Exception as exc:
    addons = [QueueUnavailable(f"{type(exc).__name__}: {exc}")]
finally:
    sys.path.remove(SCRIPTS)

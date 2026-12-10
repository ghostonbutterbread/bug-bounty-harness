"""Pipe adapter client-command handling with fake sessions; no Chrome."""
import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace

from aiohttp import web

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_control import PipeBrowser, ReplyTimeout
from test_browser_transfer_races import Request, adapter


def client_socket(monkeypatch):
    sockets = []

    class WS:
        def __init__(self, **kwargs):
            self.sent, self.closed, self.queue = [], False, asyncio.Queue()
            sockets.append(self)

        async def prepare(self, request):
            pass

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self.queue.get()
            if item is None:
                raise StopAsyncIteration
            return SimpleNamespace(type=web.WSMsgType.TEXT, data=json.dumps(item))

        async def send_json(self, data):
            self.sent.append(data)

        async def close(self, code=None, message=None):
            self.closed = True

    monkeypatch.setattr("browser_control.web.WebSocketResponse", WS)
    return sockets


async def replies(ws, count):
    for _ in range(200):
        if len(ws.sent) >= count:
            return ws.sent
        await asyncio.sleep(0.01)
    raise AssertionError(f"expected {count} replies, got {ws.sent}")


def fake_adapter(slow=()):
    b = adapter()
    b.meaningful_count = 0
    calls = []

    async def call(method, params=None, session=None, generation=None, epoch=None):
        calls.append(method)
        if method == "Target.attachToBrowserTarget":
            return {"result": {"sessionId": "root"}}
        if method in slow:
            raise ReplyTimeout("CDP reply deadline")
        return {"id": 4242, "result": {"ok": method}}

    b.call = call
    return b, calls


def test_client_cannot_close_or_crash_the_leased_browser(monkeypatch):
    async def scenario():
        sockets = client_socket(monkeypatch)
        b, calls = fake_adapter()
        route = asyncio.create_task(b.route(Request()))
        while not sockets:
            await asyncio.sleep(0)
        ws = sockets[0]
        for index, method in enumerate(("Browser.close", "Browser.crash", "Browser.getVersion"), 1):
            ws.queue.put_nowait({"id": index, "method": method})
        sent = await replies(ws, 3)
        ws.queue.put_nowait(None)
        await route
        by_id = {reply["id"]: reply for reply in sent}
        assert "disconnect" in by_id[1]["error"]["message"]
        assert "error" in by_id[2]
        assert by_id[3]["result"] == {"ok": "Browser.getVersion"}
        assert "Browser.close" not in calls and "Browser.crash" not in calls
        assert not ws.closed or calls[-1] == "Target.detachFromTarget"
    asyncio.run(scenario())


def test_one_slow_command_fails_alone_and_the_session_survives(monkeypatch):
    async def scenario():
        sockets = client_socket(monkeypatch)
        b, calls = fake_adapter(slow={"Runtime.evaluate"})
        route = asyncio.create_task(b.route(Request()))
        while not sockets:
            await asyncio.sleep(0)
        ws = sockets[0]
        ws.queue.put_nowait({"id": 7, "method": "Runtime.evaluate", "params": {}})
        ws.queue.put_nowait({"id": 8, "method": "Page.navigate", "params": {}})
        sent = await replies(ws, 2)
        assert not ws.closed
        ws.queue.put_nowait(None)
        await route
        by_id = {reply["id"]: reply for reply in sent}
        assert by_id[7]["error"]["message"] == "CDP reply deadline exceeded in browser adapter"
        assert "sessionId" not in by_id[7]
        assert by_id[8]["result"] == {"ok": "Page.navigate"}
        assert b.inflight == 0
    asyncio.run(scenario())


def test_late_reply_is_dropped_not_forwarded_as_an_event():
    async def scenario():
        b = adapter()
        sent = []

        class WS:
            async def send_json(self, data):
                sent.append(data)

        ws = WS()
        b.clients[ws] = {"root"}
        b.roots[ws] = "root"
        b._received({"id": 99, "sessionId": "root", "result": {}})
        b._received({"method": "Page.loadEventFired", "sessionId": "root", "params": {}})
        await asyncio.sleep(0)
        assert sent == [{"method": "Page.loadEventFired", "params": {}}]
    asyncio.run(scenario())


def test_reply_deadline_is_a_timeout_for_internal_callers():
    assert issubclass(ReplyTimeout, TimeoutError)
    assert PipeBrowser.call.__name__ == "call"

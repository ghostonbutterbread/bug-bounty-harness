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


def piped_adapter(monkeypatch, replies):
    """Adapter whose real call() writes to a fake pipe; `replies` maps method -> result."""
    monkeypatch.setattr(PipeBrowser, "REPLY_DEADLINE", 0.05)
    b = adapter()
    b.meaningful_count = 0
    written = []

    def write(data):
        message = json.loads(data[:-1])
        written.append(message)
        if message["method"] in replies:
            # Like Chromium, answer a session command on that session.
            reply = {"id": message["id"], "result": replies[message["method"]],
                     **({"sessionId": message["sessionId"]} if "sessionId" in message else {})}
            b.loop.call_soon_threadsafe(b._received, reply)

    b._write = write
    return b, written


def test_call_converts_a_missed_reply_deadline_to_reply_timeout(monkeypatch):
    async def scenario():
        b, written = piped_adapter(monkeypatch, {})
        try:
            await b.call("Runtime.evaluate", {"expression": "1"}, "child")
        except ReplyTimeout:
            pass
        else:
            raise AssertionError("expected ReplyTimeout")
        assert [m["method"] for m in written] == ["Runtime.evaluate"]
        assert not b.pending  # the abandoned command no longer holds a slot
        assert issubclass(ReplyTimeout, TimeoutError)  # internal callers still catch it

        b._write = lambda data: (_ for _ in ()).throw(TimeoutError("Chromium pipe write deadline"))
        try:
            await b.call("Runtime.evaluate", {}, "child")
        except ReplyTimeout:
            raise AssertionError("a pipe write deadline must stay fail-closed, not a reply timeout")
        except TimeoutError:
            pass
    asyncio.run(scenario())


def test_slow_child_command_through_real_call_fails_alone(monkeypatch):
    async def scenario():
        sockets = client_socket(monkeypatch)
        b, written = piped_adapter(monkeypatch, {
            "Target.attachToBrowserTarget": {"sessionId": "root"},
            "Target.attachToTarget": {"sessionId": "child"},
            "Target.detachFromTarget": {},
            "Page.navigate": {"frameId": "f"},
        })
        route = asyncio.create_task(b.route(Request()))
        while not sockets:
            await asyncio.sleep(0)
        ws = sockets[0]
        ws.queue.put_nowait({"id": 1, "method": "Target.attachToTarget", "params": {"targetId": "t", "flatten": True}})
        await replies(ws, 1)
        ws.queue.put_nowait({"id": 2, "method": "Runtime.evaluate", "sessionId": "child", "params": {}})
        ws.queue.put_nowait({"id": 3, "method": "Browser.close", "sessionId": "child"})
        sent = await replies(ws, 3)
        ws.queue.put_nowait({"id": 4, "method": "Page.navigate", "sessionId": "child", "params": {}})
        sent = await replies(ws, 4)
        assert not ws.closed
        # Chromium's late answer to the abandoned evaluate is dropped, not forwarded.
        late = next(m["id"] for m in written if m["method"] == "Runtime.evaluate")
        b._received({"id": late, "sessionId": "child", "result": {"result": {"value": 1}}})
        await asyncio.sleep(0.01)
        ws.queue.put_nowait(None)
        await route
        by_id = {reply["id"]: reply for reply in ws.sent}
        assert len(ws.sent) == 4
        assert by_id[2]["error"]["message"] == "CDP reply deadline exceeded in browser adapter"
        assert by_id[2]["sessionId"] == "child"
        assert by_id[3]["sessionId"] == "child" and "disconnect" in by_id[3]["error"]["message"]
        assert by_id[4] == {"id": 4, "sessionId": "child", "result": {"frameId": "f"}}
        assert "Browser.close" not in [m["method"] for m in written]
        assert b.inflight == 0
    asyncio.run(scenario())

"""Capture a chunked app through the real task-browser adapter; local pages only."""
import http.server
import json
import os
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "skills" / "chromium-test" / "scripts"))

CHUNKS = 300  # Chrome's resource-timing buffer holds 250
PAGE = """<!doctype html><title>Chunked app</title><body><div id=banner></div>
<button id=invite>Invite people</button><input name=q><div id=dialog></div>
<script>
const load = (url) => new Promise((done) => {  // like webpack: the tag goes once the chunk has run
  const tag = document.createElement("script");
  tag.src = url; tag.onload = () => { tag.remove(); done(); }; document.head.append(tag);
});
Promise.all(Array.from({length: %d}, (_, i) => load(`/static/chunk-${i}.js`))).then(() => { window.ready = true; });
document.getElementById("invite").onclick = async () => {
  await load("/static/invite-dialog.js");
  document.getElementById("banner").innerHTML = "<button>Dismiss</button>";
  document.getElementById("dialog").innerHTML = "<input type=email name=invite_email>";
  window.opened = true;
};
</script></body>""" % CHUNKS


class _App(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args) -> None:
        pass

    def do_GET(self) -> None:
        is_chunk = self.path.startswith("/static/")
        body = (
            f"(self.chunks = self.chunks || []).push([{self.path!r}, {{ run: (e) => {{ e.x = 1; }} }}]);"
            if is_chunk else PAGE
        ).encode()
        self.send_response(200)
        self.send_header("content-type", "text/javascript" if is_chunk else "text/html")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.mark.skipif(os.environ.get("BBH_LOCAL_BROWSER_SMOKE") != "1", reason="local browser opt-in")
def test_lazy_chunk_is_credited_to_the_dialog_that_loads_it(tmp_path: Path) -> None:
    from browser_control import PipeBrowser
    from browser_provisioner import attach

    chrome = shutil.which("google-chrome") or shutil.which("chromium")
    assert chrome
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/people"
    browser = PipeBrowser(
        [chrome, "--headless=new", "--remote-debugging-pipe", "--no-first-run",
         f"--user-data-dir={tmp_path / 'profile'}", "about:blank"],
        env=os.environ.copy(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        control_url = tmp_path / "cdp_url.private.txt"
        control_url.write_text(browser.serve(0, tmp_path / "control.sock"), encoding="utf-8")

        def capture(*args: str) -> dict:
            result = subprocess.run(
                [sys.executable, str(ROOT / "agents/dom_surface.py"), "capture", "--program", "demo",
                 "--shared-base", str(tmp_path / "shared"), "--cdp-url-file", str(control_url),
                 "--url", url, "--full", *args],
                cwd=ROOT, capture_output=True, text=True, timeout=60,
            )
            assert result.returncode == 0, result.stderr
            return json.loads(result.stdout)

        # The agent keeps driving its own connection while the capture attaches beside it.
        with attach(control_url.read_text(encoding="utf-8")) as driver:
            page = driver.contexts[0].pages[0]
            page.goto(url)
            page.wait_for_function("window.ready")
            root = capture("--name", "People")
            page.click("#invite")
            page.wait_for_function("window.opened")
            dialog = capture("--name", "Invite dialog", "--kind", "subsurface", "--parent-id", root["surface_node_id"])
            again = capture("--name", "People")

        assert root["gaps"] == []
        assert len(root["surface_node"]["loaded_js_chunks"]) == CHUNKS
        assert dialog["surface_node"]["new_js_chunks"] == [url.replace("/people", "/static/invite-dialog.js")]
        assert "invite_email" in {control["name"] for control in dialog["controls"]}
        # The banner pushed every control down the page; the same controls keep their IDs.
        assert set(root["dom_control_ids"]) <= set(again["dom_control_ids"])
    finally:
        browser.close()
        server.shutdown()

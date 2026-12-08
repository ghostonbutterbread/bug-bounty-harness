"""Offline regression for indexing captures made by a shell-wrapped mitmdump."""
import argparse
import importlib.util
from pathlib import Path
import sqlite3

import pytest


def test_bash_wrapper_indexes_real_flow_without_executing_wrapper(tmp_path):
    if not Path('/usr/bin/mitmdump').is_file():
        pytest.skip('system mitmdump reader unavailable')
    from agents.test_standalone_index_review import write_flow_with
    script = Path(__file__).resolve().parents[1] / 'skills/chromium-test/scripts/mitm_lane.py'
    spec = importlib.util.spec_from_file_location('wrapper_lane', script)
    lane = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lane)
    wrapper = tmp_path / 'mitmdump'
    marker = tmp_path / 'executed'
    wrapper.write_text(f'#!/bin/bash\ntouch {marker}\nexit 99\n')
    wrapper.chmod(0o700)
    capture = tmp_path / 'capture.mitm'
    write_flow_with('/usr/bin/mitmdump', capture,
                    'http://example.test/wrapper-fixture', response=True)
    db = tmp_path / 'private' / 'index.sqlite'
    db.parent.mkdir(mode=0o700)
    args = argparse.Namespace(root=str(tmp_path / 'lanes'), lane='wrapper-lane',
                              mitmdump=str(wrapper), db=str(db), flow_file=str(capture),
                              store_full_requests=True)
    result = lane.index_store(args)
    assert result.get('status') == 'indexed', result
    assert not marker.exists()
    with sqlite3.connect(db) as con:
        assert con.execute('select count(*) from requests').fetchone()[0] == 1

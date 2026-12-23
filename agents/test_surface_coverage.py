"""Cross-class mapped-surface coverage contract (no live target required)."""
from __future__ import annotations

import json
import contextlib
import io
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from agents.surface_coverage import SurfaceCoverageStore, _evidence_ref, _plain
from agents import me_ledger


ATTEMPT = {"timestamp": "2026-10-14T00:00:00Z", "tool": "probe", "target": "https://shop.example/",
           "outcome": "inert", "stop_reason": "encoded"}


class SurfaceCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        (Path(self.tmp.name) / "web_bounty/sample/web").mkdir(parents=True)
        self.store = SurfaceCoverageStore("sample", family="web_bounty", lane="web", root_override=Path(self.tmp.name))

    def discover(self, *, class_name="xss", fingerprint="bundle-v1", input_key="state") -> str:
        return self.store.discover(
            kind="wcs_action", host="shop.example", surface_key="AddressFieldsDisplayView",
            input_key=input_key, consumer="account-address-render", class_name=class_name,
            source_ref="recon/wcs/actions.jsonl", run_id="mapper-1", fingerprint=fingerprint,
        )

    def assess(self, surface_id: str, **kwargs):
        kwargs.setdefault("expected_fingerprint", "bundle-v1")
        return self.store.assess(surface_id, **kwargs)

    def test_old_sqlite_rows_and_history_read_as_narrow_review_without_rewrite(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="exhausted", evidence_refs=["A-123"],
                    reason="specific renderer reviewed", boundary="state attribute", axes=["quote"],
                    reopen_when="a new renderer build", pressure="exhausted")
        with sqlite3.connect(self.store.path) as db:
            db.execute("UPDATE assessments SET status='exhausted' WHERE surface_id=?", (surface_id,))
            db.execute("UPDATE assessment_history SET status='exhausted' WHERE surface_id=?", (surface_id,))
        before = self.store.path.read_bytes()
        brief = self.store.brief(class_name="xss")
        self.assertEqual(brief["counts"], {"bounded_review": 1})
        self.assertEqual(brief["items"][0]["status"], "bounded_review")
        self.assertEqual(brief["items"][0]["pressure"], "exhausted")
        self.assertEqual(self.store.history(surface_id, class_name="xss")[0]["status"], "bounded_review")
        self.assertEqual(self.store.history(surface_id, class_name="xss")[0]["pressure"], "exhausted")
        self.assertEqual(self.store.path.read_bytes(), before)
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute("SELECT status FROM assessments").fetchone()[0], "exhausted")
            self.assertEqual(db.execute("SELECT status FROM assessment_history").fetchone()[0], "exhausted")
        self.discover(fingerprint="bundle-v2")
        stale = self.store.brief(class_name="xss")["items"][0]
        self.assertEqual((stale["status"], stale["prior_status"]), ("stale", "bounded_review"))
        self.assertEqual(self.store.history(surface_id, class_name="xss")[0]["status"], "bounded_review")

    def test_class_filters_match_every_spelling_and_alias_without_rewriting_rows(self) -> None:
        self.discover(class_name="access_control", input_key="a")
        self.discover(class_name="dom-xss", input_key="b")
        for asked, stored in (("access-control", "access_control"), ("bfla", "access_control"),
                              ("xss", "dom-xss"), ("DOM XSS", "dom-xss")):
            with self.subTest(asked=asked):
                brief = self.store.brief(class_name=asked)
                self.assertEqual([item["class_name"] for item in brief["items"]], [stored])
        self.assertEqual(self.store.brief(class_name="sqli")["total"], 0)

    def test_assess_takes_another_spelling_but_not_another_class(self) -> None:
        surface_id = self.discover(class_name="access_control")
        self.assess(surface_id, class_name="access-control", status="in_progress", evidence_refs=["A-1"], reason="open")
        self.assertEqual([row["class_name"] for row in self.store.history(surface_id, class_name="access control")],
                         ["access_control"])
        # A role review must not close the access-control question as a whole, though it is an alias of it.
        with self.assertRaisesRegex(ValueError, "class questions are: access_control"):
            self.assess(surface_id, class_name="bfla", status="in_progress", evidence_refs=["A-1"], reason="open")

    def test_host_with_a_scheme_is_the_same_surface(self) -> None:
        surface = dict(kind="route", surface_key="GET /search", source_ref="map.jsonl", run_id="m1", class_name="xss")
        bare = self.store.discover(host="app.example", **surface)
        self.assertEqual(self.store.discover(host="https://APP.example/", **surface), bare)
        self.assertNotEqual(self.store.discover(host="app.example:8443", **surface), bare)
        for host in ("app.example", "https://app.example", "http://app.example/"):
            self.assertEqual(self.store.brief(host=host)["total"], 1, host)

    def test_surface_stored_with_a_scheme_keeps_its_id_and_review(self) -> None:
        with patch("agents.surface_coverage._bare_host", str.lower):  # how rows were written before
            old = self.store.discover(kind="route", host="https://app.example", surface_key="GET /search",
                                      source_ref="map.jsonl", run_id="m1", class_name="xss", fingerprint="v1")
        self.assess(old, class_name="xss", status="in_progress", evidence_refs=["A-1"], reason="open",
                    expected_fingerprint="v1")
        again = self.store.discover(kind="route", host="app.example", surface_key="GET /search",
                                    source_ref="map.jsonl", run_id="m1", class_name="xss", fingerprint="v1")
        self.assertEqual(again, old)
        brief = self.store.brief(host="app.example")
        self.assertEqual((brief["counts"], brief["items"][0]["host"]), ({"in_progress": 1}, "https://app.example"))

    def test_unclassified_lists_the_surfaces_brief_only_counts(self) -> None:
        self.discover()
        bare = [self.store.discover(kind="route", host="shop.example", surface_key=f"GET /{number}",
                                    source_ref="map.jsonl", run_id="m1") for number in range(3)]
        page = self.store.unclassified(limit=2)
        self.assertEqual((page["unclassified_surfaces"], page["next_offset"]), (3, 2))
        rest = self.store.unclassified(limit=2, offset=2)
        self.assertEqual([row["surface_id"] for row in page["items"] + rest["items"]], bare)
        self.assertIsNone(rest["next_offset"])
        self.assertEqual(self.store.unclassified(host="other.example")["items"], [])

    def test_new_discovery_and_review_write_canonical_statuses(self) -> None:
        surface_id = self.discover()
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 1})
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute("SELECT status FROM assessments").fetchone()[0], "no_assessment")
        result = self.assess(surface_id, class_name="xss", status="bounded_review",
                             evidence_refs=["A-123"], reason="specific renderer reviewed",
                             boundary="state attribute", axes=["quote"], reopen_when="a new renderer build")
        self.assertEqual(result["status"], "bounded_review")
        self.assertEqual(self.store.brief()["counts"], {"bounded_review": 1})
        self.assertEqual(self.store.history(surface_id, class_name="xss")[0]["status"], "bounded_review")
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual(db.execute("SELECT status FROM assessments").fetchone()[0], "bounded_review")

    def test_old_default_status_stays_readable_and_new_class_uses_new_status(self) -> None:
        surface_id = self.discover()
        with sqlite3.connect(self.store.path) as db:
            db.execute("UPDATE assessments SET status='untested' WHERE surface_id=?", (surface_id,))
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 1})
        self.store.discover(kind="route", host="shop.example", surface_key="GET /next",
                            class_name="idor", source_ref="map/next.jsonl", run_id="mapper-1")
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 2})
        with sqlite3.connect(self.store.path) as db:
            self.assertEqual({row[0] for row in db.execute("SELECT status FROM assessments")},
                             {"untested", "no_assessment"})

    def test_bounded_review_requires_exact_boundary_axes_and_evidence(self) -> None:
        surface_id = self.discover()
        for options in ({"boundary": "", "axes": ["quote"], "evidence_refs": ["A-123"]},
                        {"boundary": "state attribute", "axes": [], "evidence_refs": ["A-123"]},
                        {"boundary": "state attribute", "axes": ["quote"], "evidence_refs": []}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.assess(surface_id, class_name="xss", status="bounded_review",
                            reason="reviewed", reopen_when="a new renderer build", **options)
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 1})

    def test_closing_says_what_would_bring_someone_back(self) -> None:
        surface_id = self.discover()
        close = dict(class_name="xss", status="bounded_review", evidence_refs=["A-123"],
                     reason="quote stays encoded", boundary="state attribute", axes=["quote"])
        with self.assertRaisesRegex(ValueError, "requires reopen_when.*save in_progress"):
            self.assess(surface_id, **close)
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 1})
        self.assertEqual(self.assess(surface_id, **{**close, "status": "in_progress"})["status"], "in_progress")
        self.assertEqual(self.assess(surface_id, **close, reopen_when="a new renderer build")["status"],
                         "bounded_review")

    def test_browser_enforced_close_names_the_browser_version(self) -> None:
        surface_id = self.discover()
        close = dict(class_name="xss", status="bounded_review", evidence_refs=["A-123"],
                     axes=["inline handler"], reopen_when="a client that ships an older engine")
        held = "markup lands, CSP with strict-dynamic blocks the handler"
        with self.assertRaisesRegex(ValueError, "name the browser and version"):
            self.assess(surface_id, reason="handler blocked", boundary=held, **close)
        for named in ({"reason": "handler blocked", "boundary": held + " in Chrome 159"},
                      {"reason": "blocked in Chromium/156.0.8078.49", "boundary": held},
                      {"reason": "handler blocked", "boundary": held, "reviewed_version": "Electron 45.1.0"}):
            with self.subTest(named=named):
                self.assertEqual(self.assess(surface_id, **named, **close)["status"], "bounded_review")
        for boundary in ("quote stays encoded; the page has no enforced CSP",
                         "local shell is a genuine no-CSP context with no reachable sink",
                         "form page without script-src CSP keeps & escaped",
                         "S3 AccessDenied XML; neither CSP nor nosniff is set",
                         "takes application/csp-report JSON and returns 204",
                         "csp.shop.example returns 204 to every report"):  # no browser rule held here
            with self.subTest(boundary=boundary):
                self.assertEqual(self.assess(surface_id, reason="reviewed", boundary=boundary, **close)["status"],
                                 "bounded_review")

    def test_typed_references_must_resolve_before_assessment_write(self) -> None:
        # Typed pointers are checked on write; old opaque pointers remain readable.
        surface_id = self.discover()
        stream = Path(self.tmp.name) / "web_bounty/sample/web/attempts/_runs/probe-1/attempts.jsonl"
        stream.parent.mkdir(parents=True)
        stream.write_text(json.dumps({**ATTEMPT, "attempt_id": "A-actual", "media": "other-id"}) + "\n")
        for ref in ("attempt:probe-1:other-id", "attempt:wrong-stream:A-actual", "attempt:probe-1:",
                    "map:missing.jsonl"):
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, "evidence reference"):
                self.assess(surface_id, class_name="xss", status="in_progress",
                            evidence_refs=[ref], reason="renderer open")
        self.assertEqual(self.store.history(surface_id, class_name="xss"), [])
        self.assertEqual(self.store.brief()["counts"], {"no_assessment": 1})
        result = self.assess(surface_id, class_name="xss", status="in_progress",
                             evidence_refs=["attempt:probe-1:A-actual"], reason="renderer open")
        self.assertEqual(result["status"], "in_progress")

    def test_legacy_opaque_reference_still_writes(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="in_progress",
                    evidence_refs=["A-legacy"], reason="legacy pointer needs reconciliation")
        self.assertEqual(self.store.brief()["counts"], {"in_progress": 1})

    def test_discovery_creates_untested_class_without_static_file_index(self) -> None:
        surface_id = self.discover()
        result = self.store.brief(class_name="xss")
        self.assertEqual(result["counts"], {"no_assessment": 1})
        self.assertEqual(result["items"][0]["surface_id"], surface_id)
        self.assertEqual(result["items"][0]["source_ref"], "recon/wcs/actions.jsonl")
        self.assertTrue(self.store.path.name == "surface_coverage.sqlite")

    def test_rediscovery_is_idempotent_and_does_not_erase_assessment(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="in_progress", pressure="warm",
                          evidence_refs=["A-123"], reason="input reaches a renderer",
                          agent="pi", run_id="xss-run-1")
        self.assertEqual(self.discover(), surface_id)
        item = self.store.brief(class_name="xss")["items"][0]
        self.assertEqual(item["status"], "in_progress")
        self.assertEqual(item["pressure"], "warm")
        self.assertEqual(item["evidence_refs"], ["A-123"])
        self.assertEqual(item["agent"], "pi")
        self.assertEqual(item["assessment_run_id"], "xss-run-1")

    def test_classes_and_sibling_inputs_do_not_inherit_exhaustion(self) -> None:
        first = self.discover()
        self.discover(input_key="orgName")
        self.discover(class_name="idor")
        self.assess(first, class_name="xss", status="exhausted", evidence_refs=["A-123"],
                          reason="attribute encoding verified", boundary="state attribute in account view",
                          axes=["quote", "entity", "browser render"], reopen_when="a new bundle")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"no_assessment": 1, "bounded_review": 1})
        self.assertEqual(self.store.brief(class_name="idor")["counts"], {"no_assessment": 1})

    def test_blocked_requires_wake_condition_and_exhaustion_requires_boundary(self) -> None:
        surface_id = self.discover()
        with self.assertRaisesRegex(ValueError, "reopen"):
            self.assess(surface_id, class_name="xss", status="blocked", evidence_refs=["A-123"], reason="fixture missing")
        with self.assertRaisesRegex(ValueError, "boundary"):
            self.assess(surface_id, class_name="xss", status="exhausted", evidence_refs=["A-123"], reason="tested")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"no_assessment": 1})

    def test_new_fingerprint_reopens_old_assessment_without_erasing_evidence(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="exhausted", evidence_refs=["A-123"],
                          reason="tested", boundary="one render path", axes=["quote"], reopen_when="a new bundle")
        self.discover(fingerprint="bundle-v2")
        item = self.store.brief(class_name="xss")["items"][0]
        self.assertEqual(item["status"], "stale")
        self.assertEqual(item["prior_status"], "bounded_review")
        self.assertEqual(item["evidence_refs"], ["A-123"])
        self.assertEqual(item["fingerprint"], "bundle-v2")

    def test_new_unversioned_mapper_run_reopens_exhaustion_but_reimport_does_not(self) -> None:
        row = {"kind": "route", "host": "shop.example", "surface_key": "GET /search",
               "input_key": "query:q", "class_names": ["xss", "idor"],
               "source_ref": "recon/xss/mapper-1/sources.jsonl:s1", "run_id": "mapper-1"}
        surface_id = self.store.discover_many([row])[0]
        self.assess(surface_id, class_name="xss", status="exhausted", expected_fingerprint="",
                    evidence_refs=["A-123"], reason="reviewed", boundary="one renderer", axes=["quote"],
                    reopen_when="a new mapper run")
        self.store.discover_many([row])
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"bounded_review": 1})
        self.store.discover_many([{**row, "run_id": "mapper-2",
                                   "source_ref": "recon/xss/mapper-2/sources.jsonl:s2"}])
        item = self.store.brief(class_name="xss")["items"][0]
        self.assertEqual(item["status"], "stale")
        self.assertEqual(item["prior_status"], "bounded_review")
        self.assertEqual(item["evidence_refs"], ["A-123"])
        self.assertEqual(self.store.brief(class_name="idor")["counts"], {"no_assessment": 1})
        self.assertEqual({source["run_id"] for source in item["sources"]}, {"mapper-1", "mapper-2"})
        self.assertEqual([event["status"] for event in self.store.history(surface_id, class_name="xss")],
                         ["bounded_review"])

    def test_preexisting_unversioned_assessment_reopens_when_next_mapper_run_imports(self) -> None:
        surface_id = self.store.discover(kind="route", host="shop.example", surface_key="GET /search",
                                         source_ref="map/old.jsonl", run_id="mapper-1", class_name="xss")
        self.assess(surface_id, class_name="xss", status="exhausted", expected_fingerprint="",
                    evidence_refs=["A-123"], reason="reviewed", boundary="one renderer", axes=["quote"],
                    reopen_when="a new mapper run")
        # Simulate a database written before unversioned assessments tracked mapper runs.
        with self.store._connect() as db:
            db.execute("UPDATE assessments SET assessed_fingerprint='' WHERE surface_id=?", (surface_id,))
        self.store.discover(kind="route", host="shop.example", surface_key="GET /search",
                            source_ref="map/new.jsonl", run_id="mapper-2", class_name="xss")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"stale": 1})

    def test_old_unversioned_mapper_run_cannot_restore_exhaustion(self) -> None:
        row = {"kind": "route", "host": "shop.example", "surface_key": "GET /search",
               "source_ref": "map/old.jsonl", "run_id": "mapper-1", "class_name": "xss"}
        surface_id = self.store.discover(**row)
        self.assess(surface_id, class_name="xss", status="exhausted", expected_fingerprint="",
                    evidence_refs=["A-123"], reason="reviewed", boundary="one renderer", axes=["quote"],
                    reopen_when="a new mapper run")
        self.store.discover(**{**row, "source_ref": "map/new.jsonl", "run_id": "mapper-2"})
        with self.assertRaisesRegex(ValueError, "older mapper run"):
            self.store.discover(**row)
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"stale": 1})

    def test_older_known_fingerprint_cannot_restore_exhausted_state(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="exhausted", evidence_refs=["A-123"],
                          reason="tested", boundary="one render path", axes=["quote"], reopen_when="a new bundle")
        self.discover(fingerprint="bundle-v2")
        with self.assertRaisesRegex(ValueError, "older fingerprint"):
            self.discover(fingerprint="bundle-v1")
        self.assertEqual(self.store.brief(class_name="xss")["items"][0]["status"], "stale")

    def test_assess_rejects_review_of_obsolete_fingerprint(self) -> None:
        surface_id = self.discover()
        self.discover(fingerprint="bundle-v2")
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            self.assess(surface_id, class_name="xss", status="exhausted",
                              expected_fingerprint="bundle-v1", evidence_refs=["A-123"],
                              reason="reviewed old bundle", boundary="account render", axes=["quote"],
                              reopen_when="a new bundle")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"no_assessment": 1})

    def test_reassessment_preserves_prior_evidence_in_history(self) -> None:
        surface_id = self.discover()
        self.assess(surface_id, class_name="xss", status="blocked", evidence_refs=["A-1"],
                          reason="fixture missing", reopen_when="fixture available")
        self.assess(surface_id, class_name="xss", status="in_progress", evidence_refs=["A-2"],
                          reason="fixture now available", pressure="warm")
        self.assertEqual(self.store.brief(class_name="xss")["items"][0]["evidence_refs"], ["A-2"])
        history = self.store.history(surface_id, class_name="xss")
        self.assertEqual([event["status"] for event in history], ["blocked", "in_progress"])
        self.assertEqual(history[0]["evidence_refs"], ["A-1"])

    def test_brief_limits_items_but_counts_all_and_keeps_blocked_open(self) -> None:
        first = self.discover()
        self.discover(input_key="orgName")
        self.assess(first, class_name="xss", status="blocked", evidence_refs=["A-123"],
                          reason="needs owned fixture", reopen_when="fixture available")
        result = self.store.brief(class_name="xss", limit=1)
        self.assertEqual(result["counts"], {"blocked": 1, "no_assessment": 1})
        self.assertEqual(len(result["items"]), 1)
        self.assertEqual(result["items"][0]["status"], "blocked")

    def test_brief_can_page_through_every_counted_row(self) -> None:
        for number in range(201):
            self.discover(input_key=f"field-{number:03d}")
        first = self.store.brief(class_name="xss", limit=200)
        second = self.store.brief(class_name="xss", limit=200, offset=first["next_offset"])
        self.assertEqual(first["total"], 201)
        self.assertEqual(len(first["items"]), 200)
        self.assertEqual(len(second["items"]), 1)
        self.assertIsNone(second["next_offset"])
        self.assertEqual(len({item["surface_id"] for item in first["items"] + second["items"]}), 201)

    def test_unclassified_inventory_is_visible_without_assuming_every_class_applies(self) -> None:
        self.discover()
        self.store.discover(kind="workflow", host="shop.example", surface_key="checkout-return",
                            source_ref="recon/workflows.jsonl", run_id="mapper-1")
        result = self.store.brief(class_name="xss")
        self.assertEqual(result["counts"], {"no_assessment": 1})
        self.assertEqual(result["unclassified_surfaces"], 1)
        self.assertEqual(result["mapped_kinds"], {"wcs_action": 1, "workflow": 1})

    def test_refuses_payload_or_secret_bearing_evidence_reference(self) -> None:
        surface_id = self.discover()
        with self.assertRaises(ValueError):
            self.assess(surface_id, class_name="xss", status="in_progress",
                              evidence_refs=["https://shop.example/?token=secret"], reason="test")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"no_assessment": 1})

    def stored_reason(self, surface_id: str) -> str:
        with sqlite3.connect(self.store.path) as db:
            return db.execute("SELECT reason FROM assessments WHERE surface_id=?", (surface_id,)).fetchone()[0]

    def test_refuses_bearer_material_in_reference_but_masks_it_in_reason(self) -> None:
        surface_id = self.discover()
        for reference in ("Bearer sensitive-value", "Authorization Basic dXNlcjpwYXNz", "cookie=SESSION123"):
            with self.subTest(reference=reference), self.assertRaisesRegex(ValueError, "opaque evidence ID"):
                self.assess(surface_id, class_name="xss", status="in_progress",
                            evidence_refs=[reference], reason="review in progress")
        self.assertEqual(self.store.brief(class_name="xss")["counts"], {"no_assessment": 1})
        self.assess(surface_id, class_name="xss", status="in_progress",
                    evidence_refs=["A-123"], reason="replayed with Bearer sensitive-value")
        self.assertEqual(self.stored_reason(surface_id), "replayed with Bearer [REDACTED]")

    def test_masks_named_secret_values_in_assessment_text(self) -> None:
        surface_id = self.discover()
        for secret_text, masked in (
            ("token=sensitive-value", "token=[REDACTED]"),
            ("password: sensitive-value", "password: [REDACTED]"),
            ("api_key=sensitive-value", "api_key=[REDACTED]"),
            ("Bearer\tsensitive-value", "Bearer\t[REDACTED]"),
            ("access_token=sensitive-value", "access_token=[REDACTED]"),
            ("refresh_token=sensitive-value", "refresh_token=[REDACTED]"),
            ("client_secret=sensitive-value", "client_secret=[REDACTED]"),
            ("Cookie: sid=abc123; theme=dark", "Cookie: [REDACTED]"),
            ("Authorization: Basic dXNlcjpwYXNz", "Authorization: Basic [REDACTED]"),
            ("sent eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.sig", "sent [REDACTED]"),
            ("callback ?code=abc123&state=xyz789", "callback ?code=[REDACTED]&state=[REDACTED]"),
            ("?auth_token=Z9&session_id=Q1", "?auth_token=[REDACTED]&session_id=[REDACTED]"),
            ("X-Amz-Credential=AKIA1&X-Amz-Signature=beef", "X-Amz-Credential=[REDACTED]&X-Amz-Signature=[REDACTED]"),
            ('"password":"hunter2"', '"password":"[REDACTED]"'),
            ("aws_secret_access_key=ghi789", "aws_secret_access_key=[REDACTED]"),
            ("https://user:pass@host.example/x", "https://[REDACTED]@host.example/x"),
        ):
            with self.subTest(secret_text=secret_text):
                self.assess(surface_id, class_name="xss", status="in_progress",
                            evidence_refs=["A-123"], reason=secret_text)
                self.assertEqual(self.stored_reason(surface_id), masked)

    def test_security_vocabulary_queries_and_fragments_stay_in_prose(self) -> None:
        surface_id = self.discover()
        reason = ("the authorization code is invalid; cookie banner granted consent; "
                  "auth redirect kept ?next=/account#section and bearer authentication is required")
        self.assess(surface_id, class_name="xss", status="bounded_review", evidence_refs=["A-123"],
                    reason=reason, boundary="validation regex ^[a-z?#]+$ on state", axes=["quote?", "hash#"],
                    reopen_when="a new ?redirect consumer appears")
        self.assertEqual(self.stored_reason(surface_id), reason)

    def test_identifiers_may_name_security_fields_and_rejections_name_the_token(self) -> None:
        surface_id = self.store.discover(kind="route", host="shop.example", surface_key="POST /api/x Cookie header",
                                         input_key="Authorization header",
                                         consumer="draft-mode cookie flags HttpOnly Secure SameSite=None",
                                         class_name="access-control", source_ref="map/routes.jsonl",
                                         run_id="map-1")
        self.assertEqual(self.store.brief(surface_id=surface_id)["surface"]["input_key"], "Authorization header")
        with self.assertRaises(ValueError) as caught:
            self.store.discover(kind="route", host="shop.example", surface_key="GET /x Cookie: sid=abc123",
                                class_name="xss", source_ref="map/routes.jsonl", run_id="map-1")
        self.assertIn("'Cookie:' followed by a value", str(caught.exception))
        self.assertNotIn("abc123", str(caught.exception))
        for secret_text, value in (("cookie sid=abc123def456", "abc123def456"),
                                   ("Cookie session=0123456789abcdef", "0123456789abcdef"),
                                   ("Cookie connect.sid=s%3Aabc123.signature", "s%3Aabc123"),
                                   ("bearer abcdefghijklmnopqrst", "abcdefghijklmnopqrst"),
                                   ("Authorization dXNlcjpwYXNzd29yZDEyMzQ=", "dXNlcjpw")):
            with self.subTest(secret_text=secret_text):
                with self.assertRaisesRegex(ValueError, "authentication material") as rejected:
                    _plain(f"GET /x {secret_text}", "surface_key")
                self.assertNotIn(value, str(rejected.exception))
        for named in ("Cookie header", "Authorization header", "Set-Cookie header flags",
                      "draft-mode cookie flags HttpOnly Secure SameSite=None", "Bearer scheme"):
            with self.subTest(named=named):
                self.assertEqual(_plain(named, "consumer"), named)

    def test_typed_evidence_refs_are_parsed_by_shape_not_secret_words(self) -> None:
        surface_id = self.discover()
        run_id = "goal-media-accesstoken-original-h25"
        stream = Path(self.tmp.name) / f"web_bounty/sample/web/attempts/_runs/{run_id}/attempts.jsonl"
        stream.parent.mkdir(parents=True)
        stream.write_text(json.dumps({**ATTEMPT, "attempt_id": "A-1"}) + "\n", encoding="utf-8")
        result = self.assess(surface_id, class_name="xss", status="in_progress",
                             evidence_refs=[f"attempt:{run_id}:A-1"], reason="token parameter consumer open")
        self.assertEqual(result["evidence_refs"], [f"attempt:{run_id}:A-1"])
        self.assertNotIn("unverified_refs", result)
        self.assertEqual(_evidence_ref("map:xss/media-accesstokens-ids.md"), "map:xss/media-accesstokens-ids.md")
        with self.assertRaisesRegex(ValueError, "JWT-shaped"):
            _evidence_ref("attempt:run-1:eyJhbGciOiJIUzI1.eyJzdWIiOiIxMjM0.sig")
        with self.assertRaisesRegex(ValueError, "authentication material"):
            _evidence_ref("session_token=abc123")

    def test_reviewed_version_migrates_older_index_on_write_only(self) -> None:
        surface_id = self.discover()
        with sqlite3.connect(self.store.path) as db:
            db.execute("ALTER TABLE assessments DROP COLUMN reviewed_version")
            db.execute("ALTER TABLE assessment_history DROP COLUMN reviewed_version")
        before = self.store.path.read_bytes()
        self.assertEqual(self.store.brief()["items"][0]["reviewed_version"], "")
        self.assertEqual(self.store.path.read_bytes(), before)
        self.assess(surface_id, class_name="xss", status="in_progress", evidence_refs=["A-1"],
                    reason="open", reviewed_version="bundle-v2-local")
        self.assertEqual(self.store.brief()["items"][0]["reviewed_version"], "bundle-v2-local")
        self.assertEqual(self.store.history(surface_id, class_name="xss")[0]["reviewed_version"],
                         "bundle-v2-local")

    def test_identifier_with_query_points_to_reason(self) -> None:
        with self.assertRaisesRegex(ValueError, "keep that detail in a free-text field"):
            self.store.discover(kind="route", host="shop.example", surface_key="/search?q=1",
                                class_name="xss", source_ref="map/routes.jsonl", run_id="map-1")

    def test_bulk_import_rejects_invalid_second_row_without_partial_discovery(self) -> None:
        # A later validation error must not make the earlier mapped row visible.
        inventory = Path(self.tmp.name) / "invalid-inventory.jsonl"
        valid = {"kind": "route", "host": "shop.example", "surface_key": "/account",
                 "source_ref": "map/routes.jsonl", "run_id": "map-1", "class_names": ["xss"]}
        inventory.write_text(json.dumps(valid) + "\n" + json.dumps({**valid, "surface_key": "/checkout",
                                                                  "class_names": "xss"}) + "\n", encoding="utf-8")
        common = ("--program", "sample", "--family", "web_bounty", "--lane", "web", "--root", self.tmp.name)
        args = me_ledger.build_parser().parse_args(["surface-discover", *common, "--input-jsonl", str(inventory)])
        with self.assertRaisesRegex(ValueError, "line 2"):
            args.func(args)
        self.assertEqual(self.store.brief()["mapped_kinds"], {})

    def test_parallel_writers_preserve_all_distinct_questions_and_decisions(self) -> None:
        """Independent agents can register and assess one lane without lost writes."""
        def worker(number: int) -> str:
            store = SurfaceCoverageStore("sample", family="web_bounty", lane="web",
                                         root_override=Path(self.tmp.name))
            surface_id = store.discover(kind="route", host="shop.example", surface_key="GET /search",
                                        input_key=f"query:field-{number}", class_name="xss",
                                        source_ref=f"recon/xss/source-{number}.jsonl", run_id=f"map-{number}")
            stream = Path(self.tmp.name) / f"web_bounty/sample/web/attempts/_runs/probe-{number}/attempts.jsonl"
            stream.parent.mkdir(parents=True)
            stream.write_text(json.dumps({**ATTEMPT, "attempt_id": f"A-{number}"}) + "\n")
            store.assess(surface_id, class_name="xss", status="in_progress",
                         expected_fingerprint="", evidence_refs=[f"attempt:probe-{number}:A-{number}"],
                         reason=f"consumer {number} remains open", run_id=f"probe-{number}")
            return surface_id

        with ThreadPoolExecutor(max_workers=6) as pool:
            surface_ids = list(pool.map(worker, range(6)))
        self.assertEqual(len(set(surface_ids)), 6)
        brief = self.store.brief(class_name="xss")
        self.assertEqual(brief["counts"], {"in_progress": 6})
        self.assertEqual({item["surface_id"] for item in brief["items"]}, set(surface_ids))
        self.assertTrue(all(len(self.store.history(surface_id, class_name="xss")) == 1
                            for surface_id in surface_ids))

    def test_cli_import_brief_and_assess_work_without_shared_brain(self) -> None:
        inventory = Path(self.tmp.name) / "inventory.jsonl"
        inventory.write_text(json.dumps({
            "kind": "graphql_argument", "host": "api.example", "surface_key": "Checkout.placeOrder",
            "input_key": "comment", "consumer": "order-preview", "class_names": ["xss", "access-control"],
            "source_ref": "recon/api/operations.jsonl", "run_id": "map-1", "fingerprint": "schema-v1",
        }) + "\n", encoding="utf-8")

        def invoke(*args: str) -> dict:
            parsed = me_ledger.build_parser().parse_args(list(args))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(parsed.func(parsed), 0)
            return json.loads(out.getvalue())

        common = ("--program", "sample", "--family", "web_bounty", "--lane", "web", "--root", self.tmp.name)
        imported = invoke("surface-discover", *common, "--input-jsonl", str(inventory))
        self.assertEqual(imported["discovered"], 1)
        self.assertEqual(invoke("surface-brief", *common, "--class-name", "xss")["counts"], {"no_assessment": 1})
        self.assertEqual(invoke("surface-brief", *common, "--class-name", "access-control")["counts"], {"no_assessment": 1})
        self.assertEqual(invoke("surface-brief", *common, "--limit", "1")["next_offset"], 1)
        self.assertEqual(len(invoke("surface-brief", *common, "--limit", "1", "--offset", "1")["items"]), 1)
        surface_id = imported["surface_ids"][0]
        invoke("surface-assess", *common, "--surface-id", surface_id, "--class-name", "xss",
               "--expected-fingerprint", "schema-v1",
               "--status", "blocked", "--reason", "need owned order", "--reopen-when", "fixture available",
               "--evidence-ref", "A-123", "--agent", "coverage-test")
        self.assertEqual(invoke("surface-brief", *common, "--class-name", "xss")["counts"], {"blocked": 1})
        self.assertEqual(invoke("surface-history", *common, "--surface-id", surface_id,
                                "--class-name", "xss")["events"][0]["evidence_refs"], ["A-123"])
        self.assertEqual(invoke("surface-brief", *common, "--class-name", "access-control")["counts"], {"no_assessment": 1})


if __name__ == "__main__":
    unittest.main()

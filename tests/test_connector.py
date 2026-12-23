"""Tests for the RemMap OpenCTI connector: mocked pycti helper plus live schema validation."""
import json
import os
import sys
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))

import connector as c  # noqa: E402

LIVE = os.environ.get("REMMAP_LIVE_TESTS", "1") == "1"


class FakeHelper:
    def __init__(self, state=None):
        self.state = state
        self.sent = []
        self.logs = []

    def get_state(self):
        return self.state

    def set_state(self, state):
        self.state = state

    def send_stix2_bundle(self, bundle):
        self.sent.append(json.loads(bundle))
        return ["ok"]

    def log_info(self, msg):
        self.logs.append(("info", msg))

    def log_warning(self, msg):
        self.logs.append(("warning", msg))

    def log_error(self, msg):
        self.logs.append(("error", msg))


def vuln(n, created):
    return {
        "type": "vulnerability",
        "spec_version": "2.1",
        "id": "vulnerability--00000000-0000-5000-8000-%012d" % n,
        "created": created,
        "modified": created,
        "name": "CVE-2026-%04d" % n,
    }


IDENTITY = {
    "type": "identity", "spec_version": "2.1",
    "id": "identity--00000000-0000-5000-8000-000000000000",
    "created": "2026-12-20T00:00:00.000Z", "modified": "2026-12-20T00:00:00.000Z", "name": "RemMap",
}

V1 = vuln(1, "2026-12-01T00:00:00.000Z")
V2 = vuln(2, "2026-12-05T00:00:00.000Z")
V3 = vuln(3, "2026-12-10T00:00:00.000Z")
V4 = vuln(4, "2026-12-10T00:00:00.000Z")


class FakeTaxii:
    """Serves a TAXII envelope with pagination and added_after filtering."""

    def __init__(self, objects, page=2, fail=False, bundle=None):
        self.objects = sorted(objects, key=lambda o: o["created"])
        self.page = page
        self.fail = fail
        self.bundle = bundle
        self.calls = []

    def __call__(self, url, accept):
        self.calls.append((url, accept))
        if "threats.stix.json" in url:
            return self.bundle
        if self.fail:
            raise OSError("taxii unavailable")
        q = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        objs = self.objects
        if "added_after" in q:
            cut = c.parse_ts(q["added_after"][0])
            objs = [o for o in objs if c.parse_ts(o["created"]) > cut]
        offset = int(q.get("next", ["0"])[0])
        limit = int(q.get("limit", [str(self.page)])[0])
        chunk = objs[offset:offset + limit]
        more = offset + limit < len(objs)
        env = {"more": more}
        if chunk:
            env["objects"] = chunk
            if more:
                env["next"] = str(offset + limit)
        return env


def make(helper, fetcher, **cfg):
    return c.RemMapConnector(helper=helper, config={"remmap": cfg}, fetcher=fetcher)


class UnitTests(unittest.TestCase):
    def test_first_run_imports_all_pages_and_sets_cursor(self):
        h = FakeHelper()
        f = FakeTaxii([IDENTITY, V1, V2, V3], page=2)
        n = make(h, f, page_limit=2).run_once()
        self.assertEqual(n, 4)
        self.assertEqual(len(h.sent), 1)
        self.assertEqual(h.sent[0]["type"], "bundle")
        self.assertEqual({o["id"] for o in h.sent[0]["objects"]}, {IDENTITY["id"], V1["id"], V2["id"], V3["id"]})
        self.assertGreaterEqual(len([u for u, _ in f.calls if "taxii" in u]), 2)
        self.assertTrue(all(a == c.TAXII_ACCEPT for u, a in f.calls))
        self.assertEqual(h.state["added_after"], "2026-12-20T00:00:00.000Z")  # RemMap identity created 2026-12-20
        self.assertEqual(sorted(h.state["seen_ids"]), sorted([IDENTITY["id"], V1["id"], V2["id"], V3["id"]]))
        self.assertEqual(h.state["last_source"], "taxii")

    def test_second_run_uses_added_after_and_sends_only_new(self):
        h = FakeHelper({"added_after": "2026-12-05T00:00:00.000Z", "seen_ids": [V2["id"]]})
        f = FakeTaxii([IDENTITY, V1, V2, V3], page=10)
        n = make(h, f).run_once()
        self.assertEqual(n, 2)  # V3 plus the RemMap identity (created 2026-12-20)
        self.assertIn("added_after=2026-12-04T23%3A59%3A59.999Z", f.calls[0][0])
        self.assertEqual(sorted(o["id"] for o in h.sent[0]["objects"]), sorted([V3["id"], IDENTITY["id"]]))

    def test_no_new_objects_sends_nothing(self):
        h = FakeHelper({"added_after": "2026-12-20T00:00:00.000Z", "seen_ids": [IDENTITY["id"]]})
        n = make(h, FakeTaxii([IDENTITY, V1, V2, V3])).run_once()
        self.assertEqual(n, 0)
        self.assertEqual(h.sent, [])

    def test_same_timestamp_objects_are_not_lost_or_repeated(self):
        # V3 imported at cursor; V4 shares V3's timestamp and must still be imported once.
        h = FakeHelper({"added_after": "2026-12-09T00:00:00.000Z", "seen_ids": []})
        f = FakeTaxii([V3])
        make(h, f).run_once()
        self.assertEqual(h.state["seen_ids"], [V3["id"]])
        f2 = FakeTaxii([V3, V4])
        # Server returns objects strictly after added_after; emulate a server that re-sends the boundary.
        h.state["added_after"] = "2026-12-09T00:00:00.000Z"
        n = make(h, f2).run_once()
        self.assertEqual(n, 1)
        self.assertEqual([o["id"] for o in h.sent[-1]["objects"]], [V4["id"]])
        self.assertEqual(h.state["seen_ids"], sorted([V3["id"], V4["id"]]))

    def test_dedupe_within_batch_and_against_seen(self):
        out = c.dedupe([V1, V1, V2, {"type": "x"}, "bad"], [V2["id"]])
        self.assertEqual([o["id"] for o in out], [V1["id"]])

    def test_fallback_to_stix_bundle_when_taxii_fails(self):
        h = FakeHelper()
        bundle = {"type": "bundle", "id": "bundle--x", "objects": [IDENTITY, V1, V2]}
        f = FakeTaxii([], fail=True, bundle=bundle)
        n = make(h, f).run_once()
        self.assertEqual(n, 3)
        self.assertEqual(h.state["last_source"], "stix-bundle")
        self.assertTrue(any(lvl == "warning" for lvl, _ in h.logs))

    def test_fallback_respects_cursor(self):
        h = FakeHelper({"added_after": "2026-12-05T00:00:00.000Z", "seen_ids": [V2["id"]]})
        bundle = {"type": "bundle", "objects": [IDENTITY, V1, V2, V3]}
        n = make(h, FakeTaxii([], fail=True, bundle=bundle)).run_once()
        self.assertEqual(n, 2)  # V3 plus the RemMap identity (created 2026-12-20)
        self.assertEqual(sorted(o["id"] for o in h.sent[0]["objects"]), sorted([V3["id"], IDENTITY["id"]]))

    def test_invalid_objects_are_dropped(self):
        h = FakeHelper()
        bad = {"type": "vulnerability", "id": "indicator--00000000-0000-5000-8000-000000000009", "spec_version": "2.1"}
        older = dict(V1)
        f = FakeTaxii([V1], page=10)
        f.objects = [bad, older]
        n = make(h, f).run_once()
        self.assertEqual(n, 1)

    def test_validation_rules(self):
        ok, errs = c.validate_stix_objects([IDENTITY, V1])
        self.assertTrue(ok, errs)
        ok, errs = c.validate_stix_objects([{"type": "vulnerability", "id": V1["id"], "spec_version": "2.0"}, {"id": "x"}])
        self.assertFalse(ok)
        self.assertGreaterEqual(len(errs), 2)

    def test_rewind_one_ms(self):
        self.assertEqual(c.rewind_one_ms("2026-12-10T00:00:00.000Z"), "2026-12-09T23:59:59.999Z")
        self.assertEqual(c.rewind_one_ms("bad"), "bad")

    def test_timestamp_parsing(self):
        self.assertEqual(c.fmt_ts(c.parse_ts("2026-12-01T00:00:00Z")), "2026-12-01T00:00:00.000Z")
        self.assertIsNone(c.parse_ts("nope"))
        self.assertIsNone(c.parse_ts(None))

    def test_defaults_point_to_remmap(self):
        conn = make(FakeHelper(), FakeTaxii([]))
        self.assertEqual(conn.taxii_url, "https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/")
        self.assertEqual(conn.bundle_url, "https://remmap.com/threats.stix.json?window=all")


def live_json(url, accept):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": c.USER_AGENT})
    with urllib.request.urlopen(req, timeout=30, context=c.RemMapConnector._ssl_context()) as r:
        return r.status, r.headers.get("Content-Type", ""), json.loads(r.read().decode("utf-8"))


@unittest.skipUnless(LIVE, "live tests disabled")
class LiveSchemaTests(unittest.TestCase):
    def test_live_taxii_discovery_and_collection(self):
        s, ct, d = live_json("https://remmap.com/taxii2/", c.TAXII_ACCEPT)
        self.assertEqual(s, 200)
        self.assertIn("application/taxii+json", ct)
        self.assertEqual(d["default"], "https://remmap.com/taxii2/api1/")
        s, ct, root = live_json("https://remmap.com/taxii2/api1/", c.TAXII_ACCEPT)
        self.assertIn(c.TAXII_ACCEPT, root["versions"])
        s, ct, cols = live_json("https://remmap.com/taxii2/api1/collections/", c.TAXII_ACCEPT)
        self.assertEqual(cols["collections"][0]["title"], "remmap-ai-threats")
        self.assertFalse(cols["collections"][0]["can_write"])

    def test_live_connector_collects_valid_stix_and_dedupes_on_rerun(self):
        h = FakeHelper()
        conn = c.RemMapConnector(helper=h, config={})
        objects, state, source = conn.collect()
        self.assertEqual(source, "taxii")
        self.assertGreater(len(objects), 0)
        ok, errs = c.validate_stix_objects(objects)
        self.assertTrue(ok, errs[:5])
        ids = [o["id"] for o in objects]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertTrue(state["added_after"])
        try:
            import stix2  # optional strict validation
            for o in objects:
                stix2.parse(o, allow_custom=True)
        except ImportError:
            pass
        h.state = state
        again, _, _ = conn.collect()
        self.assertEqual(again, [], "second run with saved cursor must return no already-imported objects")
        print("live TAXII objects collected: %d" % len(objects))

    def test_live_fallback_bundle_matches_taxii_objects(self):
        conn = c.RemMapConnector(helper=FakeHelper(), config={})
        bundle = conn.fetch_bundle()
        taxii = conn.fetch_taxii()
        self.assertEqual({o["id"] for o in bundle}, {o["id"] for o in taxii})

    def test_live_csv_and_misp_exports(self):
        req = urllib.request.Request("https://remmap.com/threats.csv", headers={"User-Agent": c.USER_AGENT})
        with urllib.request.urlopen(req, timeout=30, context=c.RemMapConnector._ssl_context()) as r:
            self.assertEqual(r.status, 200)
            self.assertIn("text/csv", r.headers.get("Content-Type", ""))
            header = r.read().decode("utf-8").splitlines()[0]
        self.assertEqual(header, "id,cve,title,severity,category,ecosystem,affected_versions,source,published_at,url")
        s, ct, misp = live_json("https://remmap.com/threats.misp.json", "application/json")
        self.assertEqual(s, 200)
        self.assertIsInstance(misp, list)
        self.assertIn("Event", misp[0])
        for key in ("uuid", "info", "date", "Attribute"):
            self.assertIn(key, misp[0]["Event"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

#!/usr/bin/env python3
"""RemMap OpenCTI external-import connector.

Polls the read-only RemMap TAXII 2.1 server for STIX 2.1 objects from the
RemMap AI & MCP Security Threat Feed and imports them into OpenCTI.

- Primary source:  https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/
- Fallback source: https://remmap.com/threats.stix.json (STIX 2.1 bundle)
- Incremental:     TAXII added_after cursor kept in the connector state
- Deduplication:   object ids already imported at the cursor timestamp are skipped
"""
import json
import os
import sys
import time
import ssl
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

try:  # pycti is installed in the connector image; tests use a mocked helper.
    from pycti import OpenCTIConnectorHelper
except ImportError:  # pragma: no cover - exercised only without pycti
    OpenCTIConnectorHelper = None

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

DEFAULT_TAXII_OBJECTS_URL = "https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/"
DEFAULT_STIX_BUNDLE_URL = "https://remmap.com/threats.stix.json?window=all"
TAXII_ACCEPT = "application/taxii+json;version=2.1"
USER_AGENT = "remmap-opencti-connector/0.1.0 (+https://remmap.com/threats)"
MAX_PAGES = 1000
MAX_SEEN_IDS = 50000


def parse_ts(value):
    """Parse an RFC 3339 / ISO 8601 timestamp into an aware UTC datetime, or None."""
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def fmt_ts(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def rewind_one_ms(ts):
    """Return the timestamp 1 ms earlier, so objects sharing the cursor timestamp are re-read and deduplicated."""
    dt = parse_ts(ts)
    if dt is None:
        return ts
    return fmt_ts(dt - timedelta(milliseconds=1))


def object_time(obj):
    """Timestamp that matches the TAXII date-added used by the RemMap server (created, then modified)."""
    return parse_ts(obj.get("created")) or parse_ts(obj.get("modified"))


def dedupe(objects, seen_ids):
    """Drop objects without an id, duplicates within the batch, and already-seen ids."""
    out, batch = [], set()
    seen = set(seen_ids or [])
    for obj in objects:
        oid = obj.get("id") if isinstance(obj, dict) else None
        if not oid or oid in batch or oid in seen:
            continue
        batch.add(oid)
        out.append(obj)
    return out


def validate_stix_objects(objects):
    """Lightweight STIX 2.1 structural validation. Returns (valid, errors)."""
    errors = []
    for i, obj in enumerate(objects):
        if not isinstance(obj, dict):
            errors.append("object %d is not a JSON object" % i)
            continue
        for key in ("type", "id", "spec_version"):
            if key not in obj:
                errors.append("object %d missing %s" % (i, key))
        oid = obj.get("id", "")
        otype = obj.get("type", "")
        if not isinstance(oid, str) or "--" not in oid or not oid.startswith(str(otype) + "--"):
            errors.append("object %d has an invalid id %r for type %r" % (i, oid, otype))
        if obj.get("spec_version") != "2.1":
            errors.append("object %d spec_version is not 2.1" % i)
    return (not errors), errors


class RemMapConnector:
    def __init__(self, helper=None, config=None, fetcher=None):
        self.config = config if config is not None else load_config()
        if helper is not None:
            self.helper = helper
        else:
            if OpenCTIConnectorHelper is None:
                raise RuntimeError("pycti is not installed")
            self.helper = OpenCTIConnectorHelper(self.config)
        c = self.config.get("remmap", {}) if isinstance(self.config, dict) else {}
        self.taxii_url = os.environ.get("REMMAP_TAXII_OBJECTS_URL") or c.get("taxii_objects_url") or DEFAULT_TAXII_OBJECTS_URL
        self.bundle_url = os.environ.get("REMMAP_STIX_BUNDLE_URL") or c.get("stix_bundle_url") or DEFAULT_STIX_BUNDLE_URL
        self.page_limit = int(os.environ.get("REMMAP_PAGE_LIMIT") or c.get("page_limit") or 200)
        interval = os.environ.get("REMMAP_INTERVAL_HOURS") or c.get("interval_hours") or 6
        self.interval_seconds = max(1, int(float(interval) * 3600))
        self.fetcher = fetcher or self._http_get_json

    # ------------------------------------------------------------ helpers
    def log(self, level, msg):
        fn = getattr(self.helper, "log_" + level, None)
        if callable(fn):
            fn(msg)
        else:
            print("[%s] %s" % (level.upper(), msg), flush=True)

    @staticmethod
    def _ssl_context():
        ctx = ssl.create_default_context()
        # Some Python builds ship without a CA bundle; fall back to certifi or the system bundle.
        if not ctx.get_ca_certs():
            try:
                import certifi
                ctx.load_verify_locations(certifi.where())
            except Exception:
                if os.path.isfile("/etc/ssl/cert.pem"):
                    ctx.load_verify_locations("/etc/ssl/cert.pem")
        return ctx

    @classmethod
    def _http_get_json(cls, url, accept):
        req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=60, context=cls._ssl_context()) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def get_state(self):
        try:
            state = self.helper.get_state()
        except Exception:  # pragma: no cover
            state = None
        return state if isinstance(state, dict) else {}

    # ------------------------------------------------------------ sources
    def fetch_taxii(self, added_after=None):
        """Return STIX objects from the TAXII 2.1 collection, following pagination."""
        objects, next_token, pages = [], None, 0
        while True:
            params = {"limit": str(self.page_limit)}
            if added_after:
                params["added_after"] = rewind_one_ms(added_after)
            if next_token:
                params["next"] = next_token
            url = self.taxii_url + ("&" if "?" in self.taxii_url else "?") + urllib.parse.urlencode(params)
            env = self.fetcher(url, TAXII_ACCEPT)
            if not isinstance(env, dict) or ("objects" not in env and "more" not in env):
                raise ValueError("TAXII response is not an envelope")
            objects.extend(o for o in env.get("objects") or [] if isinstance(o, dict))
            pages += 1
            if env.get("more") and env.get("next"):
                next_token = env["next"]
                if pages >= MAX_PAGES:
                    raise RuntimeError("TAXII pagination exceeded %d pages" % MAX_PAGES)
                continue
            break
        return objects

    def fetch_bundle(self):
        bundle = self.fetcher(self.bundle_url, "application/stix+json;version=2.1")
        if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
            raise ValueError("Fallback response is not a STIX bundle")
        return [o for o in bundle.get("objects") or [] if isinstance(o, dict)]

    # ------------------------------------------------------------ run
    def collect(self):
        """Fetch new objects. Returns (objects_to_send, new_state, source)."""
        state = self.get_state()
        cursor = state.get("added_after")
        seen_ids = list(dict.fromkeys((state.get("seen_ids") or []) + (state.get("seen_at_cursor") or [])))
        source = "taxii"
        try:
            objects = self.fetch_taxii(cursor)
        except Exception as err:
            self.log("warning", "TAXII fetch failed (%s); falling back to %s" % (err, self.bundle_url))
            source = "stix-bundle"
            objects = self.fetch_bundle()
            cut = parse_ts(cursor) if cursor else None
            if cut is not None:
                objects = [
                    o for o in objects
                    if object_time(o) is None or object_time(o) > cut
                    or (object_time(o) == cut and o.get("id") not in seen_ids)
                ]

        objects = dedupe(objects, seen_ids)
        valid, errors = validate_stix_objects(objects)
        if not valid:
            self.log("warning", "Dropping invalid STIX objects: " + "; ".join(errors[:5]))
            objects = [o for o in objects if validate_stix_objects([o])[0]]

        times = [t for t in (object_time(o) for o in objects) if t is not None]
        new_cursor = cursor
        cur = parse_ts(cursor) if cursor else None
        if times:
            latest = max(times)
            if cur is None or latest > cur:
                new_cursor = fmt_ts(latest)
        all_seen = list(dict.fromkeys(seen_ids + [o["id"] for o in objects]))
        if len(all_seen) > MAX_SEEN_IDS:
            all_seen = all_seen[-MAX_SEEN_IDS:]
        new_state = {
            "added_after": new_cursor,
            "seen_ids": all_seen,
            "last_run": fmt_ts(datetime.now(timezone.utc)),
            "last_source": source,
        }
        return objects, new_state, source

    def run_once(self):
        objects, new_state, source = self.collect()
        if objects:
            bundle = {"type": "bundle", "objects": objects}
            self.helper.send_stix2_bundle(json.dumps(bundle))
            self.log("info", "Sent %d STIX objects from %s" % (len(objects), source))
        else:
            self.log("info", "No new STIX objects from %s" % source)
        try:
            self.helper.set_state(new_state)
        except Exception as err:  # pragma: no cover
            self.log("error", "Could not save connector state: %s" % err)
        return len(objects)

    def run(self):
        self.log("info", "Starting RemMap connector")
        while True:
            try:
                self.run_once()
            except (KeyboardInterrupt, SystemExit):
                self.log("info", "Connector stopped")
                sys.exit(0)
            except Exception as err:
                self.log("error", "Run failed: %s" % err)
            time.sleep(self.interval_seconds)


def load_config():
    cfg = {}
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.yml")
    if yaml is not None and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            cfg = yaml.safe_load(fh) or {}
    return cfg


if __name__ == "__main__":  # pragma: no cover
    RemMapConnector().run()

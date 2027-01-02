# RemMap OpenCTI Connector

[![Publish image](https://github.com/remmapai/remmap-opencti-connector/actions/workflows/publish-ghcr.yml/badge.svg)](https://github.com/remmapai/remmap-opencti-connector/actions/workflows/publish-ghcr.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![RemMap](https://img.shields.io/badge/RemMap-remmap.com%2Fthreats-0b7285.svg)](https://remmap.com/threats)

**More from RemMap:** [Tools](https://remmap.com/tools) · [Threat feed](https://remmap.com/threats) · [Crosswalk drift report](https://remmap.com/reports/crosswalk-drift) · [remmap.com](https://remmap.com)
External-import connector that brings the public **RemMap AI & MCP Security Threat Feed** into [OpenCTI](https://github.com/OpenCTI-Platform/opencti) as STIX 2.1 objects.

The feed lists public security advisories for the Model Context Protocol (MCP), MCP servers and SDKs, AI agents, prompt injection and tool poisoning, collected from public sources such as NVD, EUVD (ENISA), OSV.dev, CISA KEV and JVN iPedia.

- TAXII 2.1 server (read-only, no authentication): <https://remmap.com/taxii2/>
- Collection: `remmap-ai-threats`
- STIX 2.1 bundle: <https://remmap.com/threats.stix.json> (append ?window=all for the full snapshot; the connector fallback uses it)
- CSV: <https://remmap.com/threats.csv>
- MISP feed JSON: <https://remmap.com/threats.misp.json>
- Feed dashboard: <https://remmap.com/threats>

## 3-minute setup with Docker Compose

1. Clone this repository:

   ```bash
   git clone https://github.com/remmapai/remmap-opencti-connector.git
   cd remmap-opencti-connector
   ```

2. Edit `docker-compose.yml`:
   - `OPENCTI_URL`: URL of your OpenCTI instance, reachable from the container.
   - `OPENCTI_TOKEN`: API token of an OpenCTI user allowed to create knowledge.
   - `CONNECTOR_ID`: a new random UUID v4 (`python3 -c "import uuid; print(uuid.uuid4())"`).

3. Build and start:

   ```bash
   docker compose up -d --build
   docker compose logs -f connector-remmap
   ```

The connector appears in OpenCTI under **Data > Ingestion > Connectors**, and imported vulnerabilities appear under **Arsenal > Vulnerabilities**. It polls every 6 hours by default.

## How it works

1. Polls `GET https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/` and follows TAXII 2.1 pagination (`more` / `next`).
2. Uses the TAXII `added_after` parameter with a cursor stored in the OpenCTI connector state, so each run only fetches objects added since the previous run.
3. Deduplicates objects by STIX id, including objects that share the cursor timestamp.
4. Falls back to `https://remmap.com/threats.stix.json` if the TAXII server is unavailable, applying the same cursor and deduplication.
5. Sends the new objects to OpenCTI with `send_stix2_bundle`.

## Environment variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `OPENCTI_URL` | yes | – | URL of the OpenCTI instance |
| `OPENCTI_TOKEN` | yes | – | OpenCTI API token |
| `CONNECTOR_ID` | yes | – | Unique UUID v4 for this connector instance |
| `CONNECTOR_TYPE` | no | `EXTERNAL_IMPORT` | OpenCTI connector type |
| `CONNECTOR_NAME` | no | `RemMap AI & MCP Threat Feed` | Name shown in OpenCTI |
| `CONNECTOR_SCOPE` | no | `identity,vulnerability` | STIX types handled |
| `CONNECTOR_LOG_LEVEL` | no | `info` | `debug`, `info`, `warning` or `error` |
| `REMMAP_TAXII_OBJECTS_URL` | no | `https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/` | TAXII 2.1 objects endpoint |
| `REMMAP_STIX_BUNDLE_URL` | no | `https://remmap.com/threats.stix.json` | Fallback STIX 2.1 bundle |
| `REMMAP_PAGE_LIMIT` | no | `200` | Objects per TAXII page (server maximum 1000) |
| `REMMAP_INTERVAL_HOURS` | no | `6` | Polling interval in hours |

A configuration file can be used instead of environment variables: copy `src/config.yml.sample` to `src/config.yml`.

## Zero-code alternative: OpenCTI built-in TAXII 2.1 ingestion

OpenCTI can ingest the feed without this connector, using its built-in TAXII ingestion:

1. In OpenCTI, open **Data > Ingestion > TAXII feeds** and create a new TAXII feed.
2. Set the discovery / collection URL to:
   `https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/`
   (discovery URL: `https://remmap.com/taxii2/`, API root: `https://remmap.com/taxii2/api1/`).
3. Choose TAXII version **2.1**, leave authentication empty (the server is public and read-only), and choose a polling interval.
4. Save and start the feed.

The same TAXII 2.1 endpoints work with any TAXII 2.1 client, for example MISP TAXII integrations.

```bash
curl -H 'Accept: application/taxii+json;version=2.1' https://remmap.com/taxii2/
curl -H 'Accept: application/taxii+json;version=2.1' \
  'https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/?limit=100'
curl -H 'Accept: application/taxii+json;version=2.1' \
  'https://remmap.com/taxii2/api1/collections/remmap-ai-threats/objects/?added_after=2026-12-01T00:00:00Z'
```

## MISP

Import <https://remmap.com/threats.misp.json> as MISP event JSON (one MISP event per advisory, with `vulnerability`, `link` and `text` attributes and RemMap tags for severity, category and region). In MISP, use **Sync Actions > List Feeds** for feed-based imports or the event import for a one-off import.

## Splunk, Microsoft Sentinel, Elastic and QRadar (CSV)

<https://remmap.com/threats.csv> is an RFC 4180 CSV file with the columns:

`id,cve,title,severity,category,ecosystem,affected_versions,source,published_at,url`

- **Splunk**: download the file and add it as a lookup (`| inputlookup remmap-threats.csv`), or poll it with a modular input.
- **Microsoft Sentinel**: upload it as a watchlist (Watchlist alias `remmap_threats`, search key `cve`), or ingest it with a Logic App / Azure Function on a schedule.
- **Elastic**: upload it with the File Data Visualizer or index it with Logstash (`csv` filter).
- **IBM QRadar**: import it as a reference set / reference map keyed by `cve`.

## Using with flagship remmap 0.28.4

The threat feed imported by this connector is also available from the flagship [remmap](https://github.com/remmapai/remmap) CLI (v0.28.4, 942 built-in rules across 11 modules). The flagship CLI covers AI security and AI optimization, including Deterministic Workload Offloading (`remmap optimize`), and can sync live rulepacks with `remmap rules sync`:

```bash
remmap threats list
remmap threats stix
remmap crosswalk export-stix
```

For SIEM ingestion of remmap scan findings, see `remmap siem <platform>` and the native SARIF, OCSF, ECS, CEF, and LEEF output formats.

## Development and tests

```bash
python3 -m unittest discover -s tests -v
```

The tests use a mocked OpenCTI helper and validate the live remmap.com TAXII, STIX, CSV and MISP responses. Set `REMMAP_LIVE_TESTS=0` to run only the offline tests.

## License

MIT. See [LICENSE](LICENSE). Threat feed data comes from public advisory sources; check each source's terms for redistribution.

Contact: RemMap <contact@remmap.com>

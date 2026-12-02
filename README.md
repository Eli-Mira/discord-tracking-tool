# recon — recursive Discord-centric OSINT pivoter (improved v2)

Seed it with a Discord ID, username, email, phone, domain or URL, and it walks
the pivot graph breadth-first, recording every edge. Outputs JSON, CSV, HTML
and Markdown reports.

## Quick start

```bash
# 1. Copy config and add any API keys you have (all optional)
cp .env.example .env
export $(grep -v '^#' .env | xargs)

# 2. Download + verify dependencies, vendor for a self-contained build
go mod download
go mod verify
go mod vendor

# 3. Build a static, dependency-free binary
CGO_ENABLED=0 go build -o recon .

# 4. Run
./recon -seed 803511102246789120 -depth 3 -format json -out recon-out
```

## Flags

| Flag | Default | Meaning |
|------|---------|---------|
| `-seed` | (required) | Single seed: discord id, username, email, phone, domain or URL |
| `-file` | "" | File with one seed per line |
| `-depth` | 3 | Max pivot depth |
| `-workers` | 24 | Concurrent workers |
| `-timeout` | 5m | Global timeout |
| `-out` | recon-out | Output directory |
| `-format` | json | `json`, `csv`, `html`, `md` |
| `-config` | "" | JSON config file with API keys and settings |
| `-max-nodes` | 5000 | Safety cap on total nodes |
| `-max-duration` | 0 | Max runtime (0 = none) |
| `-quiet` | false | Suppress progress |
| `-version` | false | Print version and exit |

## Outputs

- `graph.json` — full graph (seed, nodes, edges)
- `nodes.csv` / `edges.csv` — tabular exports (csv format)
- `report.html` — browsable report (html format)
- `report.md` — markdown report (md format)

## Config file (`--config`)

```json
{
  "discord_bot_token": "",
  "cordcat_api_key": "",
  "hibp_api_key": "",
  "github_token": "",
  "workers": 24,
  "depth": 3,
  "timeout": "5m",
  "out": "recon-out",
  "format": "json",
  "max_nodes": 5000,
  "max_duration": "0"
}
```

API keys are read from environment variables (`DISCORD_BOT_TOKEN`,
`CORDCAT_API_KEY`, `HIBP_API_KEY`, `GITHUB_TOKEN`). Every key is optional —
without them you still get snowflake decode, Discord profile lookup, and
48-platform enumeration.

## Independence

The binary is fully static (`CGO_ENABLED=0`) and dependencies are vendored
(`go mod vendor`). It runs on any Linux x86_64 machine with no Go toolchain
or network-dependent module downloads at runtime.

## Tests

```bash
go test ./...
```

## How recursion works

Every finding becomes a new node on the next BFS level. A username yields a
Gravatar hit → that email yields a breach record → that email yields its
domain → that domain yields MX and SPF → any IP or Steam ID opens its own
branch. Deduplication is global, so a value reached by two paths is only
expanded once. `-depth` and `-max-nodes` cap runaway.

## Realistic expectations

Discord ID → profile is automatic; anything past that needs
`CORDCAT_API_KEY`, because Discord itself never exposes email or location.
Username enumeration runs unauthenticated against 48 sites. Platform status
codes can false-positive on sites that serve 200 for missing profiles — the
`body_not_match` patterns in `platforms.json` reduce this, but tune them for
your targets.

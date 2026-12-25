# Watchtower SOC

A small security operations platform. It collects SSH and web logs, detects attacks with rules mapped to MITRE ATT&CK, gives analysts a place to investigate, and blocks attackers at the web gateway.

![Overview with open alerts, events per hour and top attacking addresses](docs/images/overview.png)

## Try it

Needs Node 24 or newer. The data is simulated.

```sh
npm ci
npm run demo      # http://localhost:4000, user "analyst", password "watchtower-demo"
npm run attack    # in a second terminal: watch an intrusion appear live
```

With Docker, you can see a real block. An attacker container tries passwords against nginx until Watchtower cuts it off:

```sh
docker compose up --build -d
docker compose run --rm attacker
```

```
login attempt 11: 401
login attempt 12: 403
Blocked by Watchtower after 12 attempts.
```

## How it works

```mermaid
flowchart LR
  logs[sshd and nginx logs] --> shipper --> parse[Normalise] --> detect[Detection rules]
  detect --> alert[Alert] --> analyst[Analyst triage] --> grc[GRC finding]
  detect --> guard{Safety checks} --> block[Blocklist]
  block --> nginx[nginx auth_request]
  block --> feed[Firewall feed]
```

| Rule | ATT&CK | Automatic block |
| --- | --- | --- |
| SSH brute force | T1110.001 | 1 hour |
| SSH password spraying | T1110.003 | 6 hours |
| SSH login after repeated failures | T1078 | 24 hours |
| Web login credential stuffing | T1110.004 | 1 hour |
| Web content discovery | T1595.003 | 30 minutes |
| Web exploit attempt | T1190 | 6 hours |
| Known scanner user agent | T1595.002 | none |
| Sensitive file exposed | T1552.001 | none |

Rules are [YAML files](rules) with a playbook and known false positives. Every rule must have one test where it fires and one where it stays quiet, or the test suite fails.

![Alert page with evidence, playbook and response](docs/images/alert.png)

## Design decisions

**Blocking is treated as dangerous.** A tool that blocks addresses can also cause an outage, so the default mode only records what it would do. In enforce mode, every block expires, protected addresses are never blocked, automatic blocks are capped per hour, and old logs cannot trigger one. If an analyst releases a block, the rule does not put it back.

**Logs are attacker input.** Someone can log in with the username `x from 8.8.8.8 port 22` to make a careless parser blame another address. [The parser](src/parsers/sshd.ts) and its tests cover this.

**One attack is one alert.** Repeated events update the open alert. After it is closed, only new evidence can raise it again.

**The gateway fails open.** If Watchtower is down, the site keeps working without this layer. The [threat model](docs/threat-model.md) explains why.

**Few moving parts.** Node runs the TypeScript directly and SQLite stores the data. Detection windows live in the database, so a restart does not lose track of an attack in progress.

## Works with Riskledger

"Send to GRC" files a confirmed incident as a finding in Riskledger, a companion GRC platform built with Rails. Set `GRC_URL` and `GRC_TOKEN` to turn it on.

## Configuration

| Variable | Purpose |
| --- | --- |
| `INGEST_TOKEN`, `FEED_TOKEN` | Required. Separate tokens for sending logs and reading the blocklist |
| `RESPONSE_MODE` | `monitor` (default) or `enforce` |
| `NEVER_BLOCK` | Addresses and ranges that must never be blocked, separated by commas |
| `MAX_AUTO_BLOCKS_PER_HOUR` | Limit for automatic blocks, 50 by default |
| `ADMIN_PASSWORD` | First admin password. If missing, one is generated and printed once |
| `COOKIE_SECURE` | Set to `true` when served over HTTPS |

To follow a real log file: `INGEST_TOKEN=... npm run ship -- sshd /var/log/auth.log`

## Limits

- Runs as one process with SQLite. A large network needs a queue and a search engine behind it.
- Detection groups by single address, so an attack spread over many addresses, or over one IPv6 range, is not joined together.
- Events have no retention policy yet.
- Users are created at start-up or by the demo. There is no user management screen, MFA or single sign-on.

## Tests

`npm test` and `npm run typecheck`. CI also runs the Docker lab and fails if the attacker is not blocked.

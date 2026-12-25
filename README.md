# Watchtower SOC

A small SOC built with Node and TypeScript. It reads SSH and nginx logs, raises alerts from YAML rules mapped to MITRE ATT&CK, and can block the attacker's IP in nginx.

![Overview page](docs/images/overview.png)

## Try it

Needs Node 24 or newer. The data is simulated.

```sh
npm ci
npm run demo      # http://localhost:4000, user "analyst", password "watchtower-demo"
npm run attack    # in a second terminal: watch an intrusion appear live
```

With Docker you can see a real block. A container tries passwords against nginx until it gets cut off:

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

![Alert page](docs/images/alert.png)

## Notes on the design

- The default mode is `monitor`, which only records what would be blocked. In `enforce` mode blocks expire, there is a never-block list and a limit per hour, and old logs don't block anyone.
- If an analyst releases a block, the rule doesn't put it back.
- Usernames in SSH logs are chosen by the attacker. `x from 8.8.8.8 port 22` is a valid one, so [the parser](src/parsers/sshd.ts) only trusts the last address in the line.
- Repeated events update the open alert instead of creating new ones.
- If Watchtower is down, nginx lets requests through. See the [threat model](docs/threat-model.md).

The server runs TypeScript directly on Node, with no build step, and stores everything in SQLite. Routes are in `src/routes`, detection in `src/detection` and blocking in `src/response`.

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

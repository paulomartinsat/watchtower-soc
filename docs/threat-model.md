# Threat model

What could go wrong with Watchtower itself, and what is done about it. A SOC tool is a target: it sees everything and can cut off access.

| Threat | Defence | Where |
| --- | --- | --- |
| An attacker gets someone else blocked by writing false addresses into logs | The parser takes the address written by the server, never one inside a username | `src/parsers/sshd.ts` |
| An attacker avoids a block with a forged `X-Forwarded-For` header or another spelling of the address | nginx passes the TCP peer address, and addresses are stored in one canonical form | `deploy/nginx.conf.template`, `src/response/ip.ts` |
| A bad rule blocks real users | Monitor mode by default, never-block list, expiry, hourly limit, false positive verdict lifts the block | `src/response/blocks.ts` |
| Forged events are sent to the ingest endpoint | A bearer token that is only valid for ingest, compared in constant time | `src/auth.ts` |
| Hostile text in logs runs in the analyst's browser | React escapes output, and the content security policy forbids inline scripts | `src/app.ts` |
| A stolen database gives access to accounts | Passwords use scrypt, and session tokens are stored only as hashes | `src/auth.ts` |
| Password guessing against the console | Ten attempts per minute per address | `src/routes/session.ts` |
| Another site sends requests as the analyst | `SameSite=Strict` cookie | `src/routes/session.ts` |
| Someone hides what they did | Database triggers refuse changes to the audit log | `src/db.ts` |

## Accepted risks

**The gateway fails open.** When Watchtower does not answer within 300 ms, requests go through. Failing closed would turn any fault here into a full outage, and give attackers a cheap way to cause one. The site's own login protection still applies.

**The ingest token is shared.** Anyone who holds it can invent events, including events that block an address. Use the never-block list for critical addresses. A token per host would be the next improvement.

**The audit log can be changed by someone with access to the database file.** The triggers stop the application and accidents, not the owner of the machine. Riskledger solves this with a hash chain.

**Shared addresses.** Blocking one address can affect everybody behind the same NAT, which is why automatic blocks are short.

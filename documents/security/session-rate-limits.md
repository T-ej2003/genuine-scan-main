# Browser session rate limits

Refresh and logout each get independent source counters before authentication.
Both logout methods share the same counters. The existing trusted proxy and
IP normalization rules apply. There is no client-selected account key.

| Counter | Previous per 15 minutes | New | Workload basis |
|---|---|---|---|
| Pre-authentication | 24 shared security actions per bearer or user agent | 50/IP/minute per action | Two attempts for the existing 25-login cohort in a minute |
| Aggregate network | Shared security route 20/IP plus security IP 40/IP | 200/IP/15 minutes per action | Same 100-account network as session reads, one normal renewal per default 15-minute access lifetime plus one scope change, or one logout plus one retry |
| Account | 12 shared security actions, refresh incorrectly charged the IP | 12/15 minutes after verification | Refresh keeps the security account key. Logout has a separate allowance even when refresh is exhausted |
| Session | None | 6/15 minutes per action | Half the account allowance for one browser, leaving room for a second device under normal use |

The account limit covers attempted actions, including session-limit denials.
The session key uses the verified account and inherited authentication time
on refresh, and the verified session identifier on logout. Sessions for the
same account authenticated in the same millisecond can share a refresh
bucket. A legacy missing timestamp falls back to the verified row ID.
Neither a new session nor rotation resets the account counter.

Production requires Redis. The existing shared store increments each key
atomically with expiry. Earlier counters stay charged on later failure.
An unsuccessful store operation must fail closed. Refresh charges verified
budgets inside the active claim transaction before rotation. A denial rolls
back the claim without clearing cookies. Logout acknowledges success only
after the audit and exact session revocation commit.

Login (25/IP and 10/email per 15 minutes), recovery, invitations, MFA,
password step-up, session administration, privileged support, public verification,
connector and ingress policies are unchanged. Fifty existing sessions can
renew in a burst. Fifty fresh logins from one IP still exceed the login cap.
These are limits on attempts, not certified capacity.

Roll out consistent backend code across replicas. Rollback restores the
previous shared-network limits. Neither direction needs database changes
for this patch or a Redis flush.


## Ordinary support creation

POST /support/reports previously allowed 20 attempts per 10 minutes per
bearer or browser user agent. Different cookie sessions therefore shared a
single allowance even across networks. The route now allows 50 attempts
per source per 10 minutes (the 25-login cohort with one retry), followed by
the existing 20-attempt ceiling per opaque bearer or cookie fingerprint.
Missing credentials use the IP fallback. The network gate bounds new keys
even if an attacker varies credentials. Only successful authentication can
establish a principal. The 16 support and 30 protected writes per verified
actor per 10 minutes remain unchanged, including across rotation. This
does not alter response permissions, recent admin MFA, tenant isolation,
CSRF or upload validation. Reverting this patch reinstates the shared
browser allowance.

## Browser inventory and status reads

Batch list and allocation map now share a 300/IP/10 minute pre-authentication
ceiling (25 users, three pairs of reads each and one retry per request).
The existing 70 per 10 minutes per resource now counts bearer or cookie
fingerprints instead of grouping all cookie browsers by user agent. Printer
status uses the same credential resolver at the existing 55 per 5 minutes.
Its 120/IP/5 minute gate moves before credential accounting, so failed
authentication attempts also consume it. Missing credentials fall back to
the source address. Authenticated actor limits are unchanged. No changes
to validation evidence, QR mutation, printer events, heartbeat or dispatch.

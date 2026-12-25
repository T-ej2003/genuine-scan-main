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
password step-up, session administration, support, public verification,
connector and ingress policies are unchanged. Fifty existing sessions can
renew in a burst. Fifty fresh logins from one IP still exceed the login cap.
These are limits on attempts, not certified capacity.

Roll out consistent backend code across replicas. Rollback restores the
previous shared-network limits. Neither direction needs database changes
for this patch or a Redis flush.

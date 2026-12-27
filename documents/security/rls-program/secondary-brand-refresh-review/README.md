# Secondary-brand refresh

Apply after the reviewed Manufacturer membership successor. Verify the
predecessor contract digest and routine owner before applying `forward.sql`
through the governed initializer in one transaction. Preserve the existing
auth owner, execute grants and RLS policies.

Refresh checks each active linked Licensee's organization under the existing
bearer-bound RLS policies. It restores the predecessor organization before
auditing or rotating the token. The refresh token keeps its predecessor
organization. The access token carries the verified selected brand.

`rollback.sql` restores the predecessor function and its cross-organization
restriction. Coordinate application rollback with the SQL rollback.
Neither transition modifies existing token rows or reverses a revocation.

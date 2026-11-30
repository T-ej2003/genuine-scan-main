# Support database transition

The S09 backend requires the Support database transition before it serves the restored access-request queue. The full clean-room RLS package also includes these definitions. The historical B03 and C02 packages retain their approved scope.

Use the checkout of the exact release candidate to render both SQL artifacts. The first command emits a read-only catalogue query for the scoped database objects. Obtain the predecessor and successor fingerprints from separately qualified production-role catalogues and verify the live predecessor with the approved read-only observation path.

```sh
node scripts/aws/production-support-restoration-package.mjs fingerprint
node scripts/aws/production-support-restoration-package.mjs forward "$RELEASE_SOURCE_SHA" "$PREDECESSOR_CATALOGUE_SHA256" "$SUCCESSOR_CATALOGUE_SHA256" > support-forward.sql
node scripts/aws/production-support-restoration-package.mjs rollback "$RELEASE_SOURCE_SHA" "$PREDECESSOR_CATALOGUE_SHA256" "$SUCCESSOR_CATALOGUE_SHA256" > support-rollback.sql
```

Bind the exact source SHA, both input catalogue fingerprints, and both rendered SQL file digests to the independently approved database change. The existing database administrator runs the approved SQL as a single transaction under the governed database execution procedure. The script checks the administrator identity, database and exact before/after catalogue. A repeat that already matches the destination completes without writing. Temporary schema authority is revoked before commit. Both directions preserve existing request records and FORCE RLS.

After forward installation, verify the successor catalogue in a fresh session, then release the matching backend. On rollback, restore the prior backend before reversing the database transition. A catalogue mismatch requires new read-only evidence and review. The package does not make a production invocation.

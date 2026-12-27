# Manufacturer membership verification

A selected Licensee used to hide the manufacturer's home organization from
the Batches and Dashboard membership checks. The private invoker now reads
the bound manufacturer's live links in the existing scope-loading mode and
restores the prior setting before the caller reads any inventory. The caller
still validates the home relationship, selected brand and session.

Apply only after canonical-manufacturer-review. Match the predecessor and
source hashes in manifest.json, run forward.sql as the reviewed routine owner
in a transaction, and compare the resulting catalogue and grants against the
generated package before admitting traffic. No new grants are required.
rollback.sql restores only the previous helper and can restore the secondary
brand 404. Never roll back revocations or replay pending print work.

Verify primary → secondary → primary against distinct organizations, unrelated
and removed links, home removal and selected-brand audit attribution with the
batch-operational-read and dashboard-snapshot PostgreSQL certifications.

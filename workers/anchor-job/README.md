# External audit anchor worker

This directory documents the V2 external anchoring worker boundary. The V1 repository prepares the `audit_anchors` table but does not claim external WORM or signed-checkpoint enforcement.

The worker must:

1. Read audit rows only through an authorized read-only database role.
2. Verify the complete internal chain through the same canonical/hash rules as the gateway.
3. Compute the root for the contiguous sequence through the latest verified row.
4. Sign the checkpoint with a rotation-managed signing key outside the database.
5. Upload the signed checkpoint to WORM/compliance storage with object lock or equivalent immutability.
6. Record the destination URI and anchored sequence only after durable upload succeeds.
7. Never accept or publish a checkpoint that does not first pass verification.

No live cloud destination or signing key is included in this repository.

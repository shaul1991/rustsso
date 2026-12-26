-- Only the deployment's offline recovery role needs INSERT on this table.
-- A challenge is single-use across realms and custodian quorums.
CREATE TABLE break_glass_consumed (
    challenge_id UUID PRIMARY KEY
);
REVOKE ALL ON break_glass_consumed FROM PUBLIC, rustsso_app, rustsso_realm_admin, rustsso_legal_hold;

-- Lock out legacy writers during the copy. Preserve their replay protection without
-- deleting historical snapshots or copying the recovery details into the new ledger.
ALTER TABLE reconcile_snapshots ENABLE ROW LEVEL SECURITY;
INSERT INTO break_glass_consumed (challenge_id)
    SELECT snapshot_id FROM reconcile_snapshots
    WHERE summary->>'kind' = 'break_glass_challenge_consumed';
ALTER TABLE reconcile_snapshots FORCE ROW LEVEL SECURITY;
CREATE POLICY gitops_snapshots ON reconcile_snapshots
    USING (summary->>'kind' IS DISTINCT FROM 'break_glass_challenge_consumed');

-- Even in the correct realm, the application must not learn the incident, signers
-- or subject from the immutable audit trail or the reason for revoking a family.
CREATE POLICY private_break_glass_audit ON audit_events
    AS RESTRICTIVE FOR SELECT TO rustsso_app
    USING (auth_method <> 'break_glass' AND event_type NOT IN ('break_glass.invoked', 'break_glass.denied'));
CREATE POLICY private_break_glass_revocations ON refresh_token_families
    AS RESTRICTIVE FOR SELECT TO rustsso_app
    USING (revoke_reason IS DISTINCT FROM 'break_glass');

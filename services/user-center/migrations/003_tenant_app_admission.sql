-- The ordinary request FK is cleared by cleanup. Keep the diagnostic binding
-- for the entire code lifetime, independently of that FK and of the callback URL.
ALTER TABLE authorization_codes ADD COLUMN diagnostic_request_id uuid;
UPDATE authorization_codes c SET diagnostic_request_id=r.id
FROM authorization_requests r
WHERE c.authorization_request_id=r.id AND r.diagnostic_session_id IS NOT NULL;

-- Missing row = epoch zero, including every grant already present at upgrade.
-- Never delete or reset a counter when the corresponding grant disappears.
CREATE TABLE tenant_app_epochs (
    tenant_id uuid NOT NULL REFERENCES tenants(id),
    app_id uuid NOT NULL REFERENCES apps(id),
    epoch bigint NOT NULL CONSTRAINT ck_tenant_app_epoch CHECK (epoch > 0),
    PRIMARY KEY (tenant_id,app_id)
);

-- Keep the existing credential format. Both inputs only advance for a given pair.
CREATE FUNCTION pero_tenant_version(global_epoch bigint, pair_epoch bigint) RETURNS bigint
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT global_epoch + COALESCE(pair_epoch,0)
$$;

-- The service holds the policy lock, app SHARE, then tenant UPDATE. Issuance
-- holds tenant SHARE through commit. Lock all affected parents in device order
-- before changing children, just as retire_client_context does.
CREATE FUNCTION pero_change_tenant_app_grant(p_tenant uuid, p_app uuid, p_allow boolean)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    reason constant text := 'tenant_app_admission_changed';
BEGIN
    IF p_allow THEN
        INSERT INTO tenant_app_grants(tenant_id,app_id) VALUES(p_tenant,p_app) ON CONFLICT DO NOTHING;
    ELSE
        DELETE FROM tenant_app_grants WHERE tenant_id=p_tenant AND app_id=p_app;
    END IF;
    IF NOT FOUND THEN RETURN; END IF;

    INSERT INTO tenant_app_epochs(tenant_id,app_id,epoch) VALUES(p_tenant,p_app,1)
    ON CONFLICT (tenant_id,app_id) DO UPDATE SET epoch=tenant_app_epochs.epoch+1;

    PERFORM id FROM oauth_clients WHERE app_id=p_app ORDER BY id FOR SHARE;
    PERFORM a.id FROM app_sessions a
    WHERE a.app_id=p_app AND a.revoked_at IS NULL AND EXISTS (
        SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id
        AND c.tenant_id=p_tenant AND c.revoked_at IS NULL
    ) ORDER BY a.id FOR UPDATE;

    -- The child trigger queues back-channel logout and retires its credentials.
    UPDATE client_sessions c SET revoked_at=clock_timestamp(),revoke_reason=reason
    FROM app_sessions a WHERE a.id=c.app_session_id AND a.app_id=p_app
      AND c.tenant_id=p_tenant AND c.revoked_at IS NULL;
    UPDATE app_sessions a SET revoked_at=clock_timestamp(),revoke_reason=reason
    WHERE a.app_id=p_app AND a.revoked_at IS NULL
      AND EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.tenant_id=p_tenant)
      AND NOT EXISTS (SELECT 1 FROM client_sessions c WHERE c.app_session_id=a.id AND c.revoked_at IS NULL);

    -- Also cover codes not yet associated with a client session and legacy grants.
    DELETE FROM authorization_codes WHERE tenant_id=p_tenant AND app_id=p_app;
    UPDATE refresh_tokens SET revoked_at=clock_timestamp(),revoke_reason=reason
    WHERE tenant_id=p_tenant AND app_id=p_app AND revoked_at IS NULL;

    -- The insert trigger has already added newly visible people. Keep former
    -- members in the projection, even when no current eligibility remains.
    INSERT INTO account_sync_deliveries(client_id,user_id,tenant_id,kind,endpoint)
    SELECT c.id,h.user_id,p_tenant,'tenant.membership.changed',c.account_sync_uri
    FROM tenant_app_history h JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=p_app AND h.tenant_id=p_tenant
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;

    -- Read source terms, not effective access: the last eligible organization
    -- may have just disappeared, which is exactly when an account needs sync.
    INSERT INTO account_sync_deliveries(client_id,user_id,kind,endpoint)
    SELECT c.id,h.user_id,'sync.requested',c.account_sync_uri
    FROM tenant_app_history h
    JOIN app_access_terms a ON a.app_id=h.app_id AND a.user_id=h.user_id
    JOIN apps app ON app.id=h.app_id
    JOIN oauth_clients c ON c.app_id=h.app_id
    WHERE h.app_id=p_app AND h.tenant_id=p_tenant
      AND a.admission_origin='organization' AND a.status='active' AND app.organization_auto_access
      AND c.status='active' AND c.account_sync_uri IS NOT NULL;
END $$;

-- A request and its keyset checkpoints survive worker restarts. Completed requests
-- remain idempotent for the same retention window as delivery history.
ALTER TABLE oauth_clients ADD COLUMN sync_revision bigint NOT NULL DEFAULT 0;
CREATE TABLE account_resync_jobs (
    id uuid PRIMARY KEY,
    client_id uuid NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    revision bigint NOT NULL,
    status text NOT NULL DEFAULT 'accounts',
    after_user uuid,
    after_tenant uuid,
    accounts bigint NOT NULL DEFAULT 0,
    memberships bigint NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    CONSTRAINT ck_resync_status CHECK (
        (finished_at IS NULL AND status IN ('accounts','memberships')) OR
        (finished_at IS NOT NULL AND status IN ('completed','cancelled'))
    )
);
CREATE UNIQUE INDEX ux_resync_running ON account_resync_jobs(client_id) WHERE finished_at IS NULL;
CREATE INDEX ix_resync_client ON account_resync_jobs(client_id,created_at DESC,id DESC);
CREATE INDEX ix_resync_next ON account_resync_jobs(updated_at,id) WHERE finished_at IS NULL;
CREATE INDEX ix_resync_finished ON account_resync_jobs(finished_at) WHERE finished_at IS NOT NULL;

-- Use a revision instead of copying callback addresses to the job. Switching
-- away and back invalidates both an old confirmation and an unfinished job.
CREATE FUNCTION invalidate_account_resync() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.sync_revision := OLD.sync_revision + 1;
    UPDATE account_resync_jobs SET status='cancelled',finished_at=now(),updated_at=now()
    WHERE client_id=OLD.id AND finished_at IS NULL;
    RETURN NEW;
END $$;
CREATE TRIGGER invalidate_account_resync BEFORE UPDATE ON oauth_clients
FOR EACH ROW WHEN ((OLD.account_sync_uri,OLD.account_sync_enabled,OLD.status,OLD.scopes,OLD.type,OLD.app_id)
    IS DISTINCT FROM (NEW.account_sync_uri,NEW.account_sync_enabled,NEW.status,NEW.scopes,NEW.type,NEW.app_id))
EXECUTE FUNCTION invalidate_account_resync();

ALTER TABLE account_sync_deliveries ADD COLUMN resync_id uuid;
CREATE INDEX ix_sync_priority ON account_sync_deliveries ((resync_id IS NOT NULL),next_attempt_at)
    WHERE delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_sync_resync_pending ON account_sync_deliveries (client_id,expires_at)
    WHERE resync_id IS NOT NULL AND delivered_at IS NULL AND cancelled_at IS NULL AND expired_at IS NULL;
CREATE INDEX ix_sync_client_history ON account_sync_deliveries(client_id,created_at,id);
CREATE INDEX ix_logout_history ON backchannel_logout_deliveries(created_at,id);
CREATE INDEX ix_logout_client_history ON backchannel_logout_deliveries(client_id,created_at,id);
-- Include cancelled and expired rows so both history filters skip successes.
CREATE INDEX ix_sync_undelivered_history ON account_sync_deliveries(created_at,id)
    WHERE delivered_at IS NULL;
CREATE INDEX ix_logout_undelivered_history ON backchannel_logout_deliveries(created_at,id)
    WHERE delivered_at IS NULL;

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

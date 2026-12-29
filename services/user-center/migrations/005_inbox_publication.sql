-- Separate the volatile default from ADD COLUMN: pre-upgrade rows are already
-- committed before the migration lock and need neither a rewrite nor backfill.
-- Use the top-level transaction, not xmin (mutable and possibly a subxid).
ALTER TABLE inbox_messages ADD COLUMN published_xid xid8;
ALTER TABLE inbox_messages ALTER COLUMN published_xid SET DEFAULT pg_current_xact_id();

-- Organization decisions disappear while the applicant is not a member.
-- A fresh membership must not reactivate an older bulk-read confirmation.
ALTER TABLE tenant_members ADD COLUMN active_since_xid xid8;
CREATE FUNCTION inbox_member_activation() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP='INSERT' OR OLD.status<>'active' THEN
        NEW.active_since_xid := pg_current_xact_id();
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER inbox_member_activation BEFORE INSERT OR UPDATE OF status ON tenant_members
    FOR EACH ROW WHEN (NEW.status='active') EXECUTE FUNCTION inbox_member_activation();

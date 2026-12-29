-- No changes to existing history, credentials or grants.
CREATE TABLE portal_categories (
    id uuid PRIMARY KEY DEFAULT uuidv7(),
    name citext NOT NULL UNIQUE CHECK (length(name::text) BETWEEN 1 AND 40 AND btrim(name::text)=name::text),
    enabled boolean NOT NULL DEFAULT true,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0)
);
CREATE TABLE app_portal_settings (
    app_id uuid PRIMARY KEY REFERENCES apps ON DELETE CASCADE,
    category_id uuid REFERENCES portal_categories,
    launch_client_id uuid,
    notice text,
    notice_from timestamptz,
    notice_until timestamptz,
    revision bigint NOT NULL DEFAULT 1 CHECK (revision > 0),
    CONSTRAINT fk_portal_client FOREIGN KEY (launch_client_id,app_id) REFERENCES oauth_clients(id,app_id),
    CONSTRAINT ck_portal_notice CHECK (
        (notice IS NULL AND notice_from IS NULL AND notice_until IS NULL) OR
        (notice IS NOT NULL AND length(btrim(notice)) BETWEEN 1 AND 300 AND notice_from IS NOT NULL AND notice_until IS NOT NULL AND notice_from < notice_until))
);
CREATE INDEX ix_portal_category ON app_portal_settings(category_id) WHERE category_id IS NOT NULL;

-- Row present with a NULL tenant means that the space was physically removed.
-- Even when only one other space remains, require a deliberate switch or reset.
CREATE TABLE user_portal_spaces (
    user_id uuid NOT NULL,
    app_id uuid NOT NULL,
    tenant_id uuid REFERENCES tenants ON DELETE SET NULL,
    PRIMARY KEY (user_id,app_id),
    CONSTRAINT fk_portal_access FOREIGN KEY (user_id,app_id) REFERENCES user_app_access ON DELETE CASCADE
);
CREATE INDEX ix_portal_tenant ON user_portal_spaces(tenant_id);
CREATE FUNCTION forget_portal_space() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM user_portal_spaces WHERE user_id=NEW.user_id AND app_id=NEW.app_id;
    RETURN NEW;
END $$;
CREATE TRIGGER forget_portal_space AFTER UPDATE OF status,admission_origin ON user_app_access
    FOR EACH ROW WHEN (NEW.status='disabled' AND NEW.admission_origin='explicit')
    EXECUTE FUNCTION forget_portal_space();

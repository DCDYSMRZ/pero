-- A previously published reminder or invitation can become current again.
-- NULL predates this migration or has never needed a new visibility boundary.
-- Record the top-level transaction on the source row, without inbox fan-out.
ALTER TABLE apps ADD COLUMN inbox_visible_xid xid8;
ALTER TABLE tenants ADD COLUMN inbox_visible_xid xid8;
ALTER TABLE user_app_access ADD COLUMN inbox_visible_xid xid8;

CREATE FUNCTION inbox_visibility_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.inbox_visible_xid := pg_current_xact_id();
    RETURN NEW;
END $$;

CREATE TRIGGER inbox_app_reactivated BEFORE UPDATE OF status ON apps
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();
CREATE TRIGGER inbox_tenant_reactivated BEFORE UPDATE OF status ON tenants
    FOR EACH ROW WHEN (NEW.status='active' AND OLD.status<>'active')
    EXECUTE FUNCTION inbox_visibility_changed();

-- A grant can be deleted and recreated with the same deadline. A non-NULL
-- explicit_until requires active status (ck_app_access_scope).
CREATE TRIGGER inbox_access_inserted BEFORE INSERT ON user_app_access
    FOR EACH ROW WHEN (NEW.explicit_until IS NOT NULL)
    EXECUTE FUNCTION inbox_visibility_changed();
CREATE TRIGGER inbox_access_changed BEFORE UPDATE OF explicit_until ON user_app_access
    FOR EACH ROW WHEN (NEW.explicit_until IS NOT NULL AND OLD.explicit_until IS DISTINCT FROM NEW.explicit_until)
    EXECUTE FUNCTION inbox_visibility_changed();

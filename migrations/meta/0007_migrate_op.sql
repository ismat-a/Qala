-- Tenant migration runner: outbox'a `migrate` işi.
ALTER TABLE pending_ops DROP CONSTRAINT pending_ops_kind_check;
ALTER TABLE pending_ops ADD CONSTRAINT pending_ops_kind_check
    CHECK (kind IN ('provision', 'deprovision', 'migrate'));

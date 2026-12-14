-- Prior requests had no persisted delivery preference.
ALTER TABLE signers ADD COLUMN url_delivery BOOLEAN NOT NULL DEFAULT FALSE;

-- The daily prune owns a separate queue job from the frequent webhook dispatcher.
ALTER TABLE webhook_schedule ADD COLUMN prune_job_id TEXT REFERENCES jobs (id);
CREATE INDEX webhook_deliveries_prune ON webhook_deliveries (occurred_at) WHERE finished;
CREATE INDEX completion_downloads_expiry ON completion_downloads (expires_at);

-- HLP-241: refuse queued blob deletion while another SQL reference exists.
-- Index the live-reference anti-join. attachments.storage_key is UNIQUE.
CREATE INDEX messages_raw_blob_reference ON messages(raw_message);

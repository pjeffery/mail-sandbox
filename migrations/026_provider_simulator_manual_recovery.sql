-- HLP-128: persistent synthetic AUTH failures require explicit recovery.
-- Fixed-mode and normal credentials remain unchanged.
ALTER TABLE provider_simulator_sequences
  ADD COLUMN manually_recovered boolean NOT NULL DEFAULT false;

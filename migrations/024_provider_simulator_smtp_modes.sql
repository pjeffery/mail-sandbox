-- HLP-127: provider-shaped SMTP scenarios follow HLP-126's API modes.
-- No settings or credentials are enabled automatically.
ALTER TABLE provider_simulator_credentials
  DROP CONSTRAINT provider_simulator_credentials_mode_check;
ALTER TABLE provider_simulator_credentials
  ADD CONSTRAINT provider_simulator_credentials_mode_check CHECK (mode IN (
    'accepted', 'unavailable', 'recipient_rejected', 'bad_request',
    'unauthorized', 'forbidden', 'unprocessable', 'rate_limited',
    'server_error', 'delayed_timeout', 'malformed_json', 'ambiguous_after_accept',
    'smtp_temp_unavailable', 'smtp_throttled', 'smtp_auth_rejected',
    'smtp_recipient_rejected', 'smtp_message_rejected', 'smtp_delayed_timeout',
    'smtp_disconnect_before', 'smtp_disconnect_after'
  ));
ALTER TABLE provider_simulator_events
  DROP CONSTRAINT provider_simulator_events_outcome_check;
ALTER TABLE provider_simulator_events
  ADD CONSTRAINT provider_simulator_events_outcome_check CHECK (outcome IN (
    'captured', 'simulated_unavailable', 'simulated_rejected',
    'simulated_rate_limited', 'simulated_timeout', 'ambiguous_after_capture',
    'simulated_disconnected'
  ));

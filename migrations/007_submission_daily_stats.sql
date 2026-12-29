-- Durable aggregate reporting survives message-content retention. The rows
-- contain counts only: no sender, recipient, subject or message identifiers.
CREATE TABLE submission_daily_stats (
 day date NOT NULL,
 transport text NOT NULL CHECK(transport IN ('smtp','api','web')),
 accepted integer NOT NULL DEFAULT 0 CHECK(accepted >= 0),
 internal_deliveries integer NOT NULL DEFAULT 0
   CHECK(internal_deliveries >= 0),
 PRIMARY KEY(day, transport)
);

-- Seed the aggregate from whatever retained messages still exist at upgrade
-- time. History already removed by message retention cannot be reconstructed.
WITH transmissions AS (
 SELECT
   COALESCE(smtp_session_id, 'legacy:' || id::text) AS transmission_id,
   min(received_at) AS accepted_at,
   count(*)::int AS stored_copies,
   CASE
     WHEN smtp_session_id LIKE 'api:%' THEN 'api'
     WHEN smtp_session_id LIKE 'web:%' THEN 'web'
     ELSE 'smtp'
   END AS transport
 FROM messages
 GROUP BY
   COALESCE(smtp_session_id, 'legacy:' || id::text),
   CASE
     WHEN smtp_session_id LIKE 'api:%' THEN 'api'
     WHEN smtp_session_id LIKE 'web:%' THEN 'web'
     ELSE 'smtp'
   END
)
INSERT INTO submission_daily_stats(
 day,transport,accepted,internal_deliveries
)
SELECT
 (accepted_at AT TIME ZONE 'Australia/Sydney')::date,
 transport,
 count(*)::int,
 COALESCE(sum(GREATEST(stored_copies - 1, 0)), 0)::int
FROM transmissions
GROUP BY 1,2;

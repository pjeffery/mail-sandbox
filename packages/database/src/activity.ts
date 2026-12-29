import type { PoolClient } from "pg";
import { pool } from "./index.js";

export const platformReportingTimeZone = "Australia/Sydney";

function reportingTransport(source: string) {
  if (source.startsWith("api:")) return "api";
  if (source === "web") return "web";
  return "smtp";
}

/**
 * Persist one accepted transmission in the same transaction as message capture.
 * These aggregate rows deliberately outlive message retention so 30/90-day
 * reporting remains truthful after message content has expired.
 */
export async function recordSubmissionActivity(
  db: PoolClient,
  source: string,
  internalDeliveries: number,
  acceptedAt: Date | string = new Date(),
) {
  await db.query(
    `INSERT INTO submission_daily_stats(
       day,transport,accepted,internal_deliveries
     ) VALUES(
       ($1::timestamptz AT TIME ZONE $2)::date,$3,1,$4
     )
     ON CONFLICT(day,transport) DO UPDATE SET
       accepted=submission_daily_stats.accepted + 1,
       internal_deliveries=
         submission_daily_stats.internal_deliveries + EXCLUDED.internal_deliveries`,
    [
      acceptedAt,
      platformReportingTimeZone,
      reportingTransport(source),
      internalDeliveries,
    ],
  );
}

/** Return explicit zero-filled daily buckets for a bounded local-date period. */
export async function platformActivity(startDate: string, endDate: string) {
  const { rows } = await pool.query(
    `WITH days AS (
       SELECT generate_series($1::date, $2::date, interval '1 day')::date AS day
     ),
     daily AS (
       SELECT
         day,
         COALESCE(sum(accepted), 0)::int AS accepted,
         COALESCE(sum(accepted) FILTER (WHERE transport='smtp'), 0)::int AS smtp,
         COALESCE(sum(accepted) FILTER (WHERE transport='api'), 0)::int AS api,
         COALESCE(sum(accepted) FILTER (WHERE transport='web'), 0)::int AS web,
         COALESCE(sum(internal_deliveries), 0)::int AS internal_deliveries
       FROM submission_daily_stats
       WHERE day BETWEEN $1::date AND $2::date
       GROUP BY day
     )
     SELECT
       to_char(days.day, 'YYYY-MM-DD') AS date,
       COALESCE(daily.accepted, 0)::int AS accepted,
       COALESCE(daily.smtp, 0)::int AS smtp,
       COALESCE(daily.api, 0)::int AS api,
       COALESCE(daily.web, 0)::int AS web,
       COALESCE(daily.internal_deliveries, 0)::int AS internal_deliveries
     FROM days
     LEFT JOIN daily USING(day)
     ORDER BY days.day`,
    [startDate, endDate],
  );

  const days = rows.map((row) => ({
    date: String(row.date),
    accepted: Number(row.accepted),
    smtp: Number(row.smtp),
    api: Number(row.api),
    web: Number(row.web),
    internal_deliveries: Number(row.internal_deliveries),
  }));

  const totals = days.reduce(
    (sum, day) => ({
      accepted: sum.accepted + day.accepted,
      smtp: sum.smtp + day.smtp,
      api: sum.api + day.api,
      web: sum.web + day.web,
      internal_deliveries: sum.internal_deliveries + day.internal_deliveries,
    }),
    { accepted: 0, smtp: 0, api: 0, web: 0, internal_deliveries: 0 },
  );

  return {
    timeZone: platformReportingTimeZone,
    start: startDate,
    end: endDate,
    days,
    totals,
  };
}

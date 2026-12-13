// ==========================================
// OWNER DASHBOARD (owner role only)
// ==========================================
//   GET /manager/owner/summary?from=YYYY-MM-DD&to=YYYY-MM-DD
//     -> { range, sales, members, staff }
// Dates are whole UTC days; "to" is included. Default: last 30 days.

import express from "express";

const DAY_MS = 24 * 60 * 60 * 1000;
const MAX_DAYS = 731;

// Turn ?from/?to into a [start, end) range of whole UTC days
export function parseRange(from, to, now = new Date()) {
  const isDay = (v) => typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v);
  const today = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));

  let end = isDay(to) ? new Date(`${to}T00:00:00Z`) : today;
  if (Number.isNaN(end.getTime())) end = today;
  end = new Date(end.getTime() + DAY_MS); // include the "to" day

  let start = isDay(from) ? new Date(`${from}T00:00:00Z`) : new Date(end.getTime() - 30 * DAY_MS);
  if (Number.isNaN(start.getTime())) start = new Date(end.getTime() - 30 * DAY_MS);

  if (start >= end) start = new Date(end.getTime() - DAY_MS);
  if (end.getTime() - start.getTime() > MAX_DAYS * DAY_MS) {
    start = new Date(end.getTime() - MAX_DAYS * DAY_MS);
  }
  return { start, end };
}

export function createOwnerRouter({ supabase }) {
  const router = express.Router();

  const ownerOnly = (req, res, next) =>
    req.manager?.role === "owner"
      ? next()
      : res.status(403).json({ error: "Only the owner can see this." });

  router.get("/manager/owner/summary", ownerOnly, async (req, res) => {
    try {
      const { start, end } = parseRange(req.query.from, req.query.to);
      const args = { p_from: start.toISOString(), p_to: end.toISOString() };

      const [sales, members, staff] = await Promise.all([
        supabase.rpc("owner_sales_summary", args),
        supabase.rpc("owner_member_summary", args),
        supabase.rpc("owner_staff_summary", args),
      ]);
      const failed = [sales, members, staff].find((r) => r.error);
      if (failed) {
        console.error("Owner summary error:", failed.error.message);
        return res.status(500).json({
          error: "Could not load the figures. Has the owner dashboard SQL been run?",
        });
      }

      res.json({
        range: {
          from: start.toISOString().slice(0, 10),
          to: new Date(end.getTime() - DAY_MS).toISOString().slice(0, 10),
        },
        generated_at: new Date().toISOString(),
        sales: sales.data,
        members: members.data,
        staff: staff.data,
      });
    } catch (err) {
      console.error("Owner summary error:", err.message);
      res.status(500).json({ error: "Could not load the figures." });
    }
  });

  return router;
}

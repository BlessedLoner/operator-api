// ==========================================
// LIVE PRESENCE (who is on right now)
// ==========================================
//   POST /stopped/heartbeat       stopped operators (same as /operator/heartbeat)
//   POST /manager/heartbeat       any signed-in manager-app account
//   GET  /manager/owner/live      owner only: online now + active today
//
// Apps check in every 30 seconds; "online" means seen in the last
// ONLINE_WINDOW_MINUTES. "Active today" starts at the owner's local
// midnight, sent as ?today_start=ISO (falls back to UTC midnight).

import express from "express";

export const ONLINE_WINDOW_MINUTES = 2;
const HOUR_MS = 60 * 60 * 1000;

// Accept a client "today start" only if it is within the last ~38 hours
// (covers every time zone); otherwise use UTC midnight.
export function todayStart(value, now = new Date()) {
  const utcMidnight = new Date(
    Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()),
  );
  if (typeof value !== "string" || value.length > 40) return utcMidnight;
  const t = new Date(value);
  if (Number.isNaN(t.getTime())) return utcMidnight;
  const age = now.getTime() - t.getTime();
  if (age < 0 || age > 38 * HOUR_MS) return utcMidnight;
  return t;
}

export function countBy(rows, key) {
  const out = {};
  for (const r of rows) {
    const k = r?.[key] || "unknown";
    out[k] = (out[k] || 0) + 1;
  }
  return out;
}

export function createPresenceRouter({ supabase }) {
  const router = express.Router();

  const touchOperator = async (req, res) => {
    try {
      // requireOperator has already forced operator_id to the signed-in operator
      const id = req.operator?.id;
      if (!id) return res.status(401).json({ error: "Please sign in again." });
      await supabase
        .from("operator_accounts")
        .update({ last_seen_at: new Date().toISOString() })
        .eq("id", id);
      res.json({ success: true });
    } catch (err) {
      console.error("Heartbeat error:", err.message);
      res.status(500).json({ error: "Heartbeat failed." });
    }
  };
  router.post("/stopped/heartbeat", touchOperator);

  router.post("/manager/heartbeat", async (req, res) => {
    try {
      await supabase
        .from("managers")
        .update({ last_seen_at: new Date().toISOString() })
        .eq("id", req.manager.id);
      res.json({ ok: true });
    } catch (err) {
      console.error("Manager heartbeat error:", err.message);
      res.status(500).json({ error: "Heartbeat failed." });
    }
  });

  router.get("/manager/owner/live", async (req, res) => {
    if (req.manager?.role !== "owner") {
      return res.status(403).json({ error: "Only the owner can see this." });
    }
    try {
      const now = new Date();
      const onlineSince = new Date(now.getTime() - ONLINE_WINDOW_MINUTES * 60 * 1000).toISOString();
      const todaySince = todayStart(req.query.today_start, now).toISOString();

      const count = (table, column, since) =>
        supabase
          .from(table)
          .select("id", { count: "exact", head: true })
          .gte(column, since);

      const [membersOnline, membersToday, opsOnline, opsToday, mgrsOnline, mgrsToday] =
        await Promise.all([
          count("user_profiles", "last_active_at", onlineSince),
          count("user_profiles", "last_active_at", todaySince),
          supabase
            .from("operator_accounts")
            .select("id, username, full_name, operator_type, last_seen_at")
            .gte("last_seen_at", onlineSince)
            .order("last_seen_at", { ascending: false })
            .limit(500),
          count("operator_accounts", "last_seen_at", todaySince),
          supabase
            .from("managers")
            .select("id, username, full_name, role, last_seen_at")
            .gte("last_seen_at", onlineSince)
            .order("last_seen_at", { ascending: false })
            .limit(500),
          count("managers", "last_seen_at", todaySince),
        ]);

      const failed = [membersOnline, membersToday, opsOnline, opsToday, mgrsOnline, mgrsToday]
        .find((r) => r.error);
      if (failed) {
        console.error("Owner live error:", failed.error.message);
        return res.status(500).json({
          error: "Could not load live figures. Has the live activity SQL been run?",
        });
      }

      const ops = opsOnline.data || [];
      const mgrs = mgrsOnline.data || [];
      res.json({
        generated_at: now.toISOString(),
        online_window_minutes: ONLINE_WINDOW_MINUTES,
        today_start: todaySince,
        members: {
          online_now: membersOnline.count || 0,
          active_today: membersToday.count || 0,
        },
        operators: {
          online_now: ops.length,
          active_today: opsToday.count || 0,
          online_by_type: countBy(ops, "operator_type"),
          online: ops,
        },
        managers: {
          online_now: mgrs.length,
          active_today: mgrsToday.count || 0,
          online_by_role: countBy(mgrs, "role"),
          online: mgrs,
        },
      });
    } catch (err) {
      console.error("Owner live error:", err.message);
      res.status(500).json({ error: "Could not load live figures." });
    }
  });

  return router;
}

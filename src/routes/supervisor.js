// ==========================================
// SUPERVISOR ROUTES
// ==========================================
// Queue:
//   GET  /operator/queue-status                 (operator: is my work paused?)
//   GET  /manager/queue-controls                (any manager)
//   POST /manager/queue-controls                (supervisor) { scope, paused, message }
// What managers see:
//   GET  /manager/my-view                       (any manager: my limits)
//   GET  /manager/supervisor/managers           (supervisor)
//   PUT  /manager/supervisor/managers/:id/view  (supervisor)
// Staff chat (manager <-> supervisors):
//   GET  /manager/staff-chat/threads
//   GET  /manager/staff-chat/unread
//   GET  /manager/staff-chat/:managerId
//   POST /manager/staff-chat/:managerId         { body, kind: message|report }

import express from "express";
import { QUEUE_SCOPES } from "../lib/supervisor.js";

const OPERATOR_SCOPES = { regular: "regular", stopped: "stopped", poke: "poke", outreach: "outreach" };

export function createSupervisorRouter({ supabase, requireRole, rateLimit, data }) {
  const router = express.Router();
  const supervisorOnly = requireRole("supervisor");
  const isSupervisor = (req) => ["owner", "supervisor"].includes(req.manager?.role);

  // ---------------- QUEUE ----------------

  router.get("/operator/queue-status", async (req, res) => {
    const scope = OPERATOR_SCOPES[req.operator?.operator_type];
    if (!scope) return res.json({ paused: false, message: null });
    res.json(await data.queuePause(scope));
  });

  router.get("/manager/queue-controls", async (req, res) => {
    try {
      const { data: rows, error } = await supabase
        .from("queue_controls")
        .select("scope, paused, message, updated_at, updated_by");
      if (error) throw error;
      res.json({ controls: rows || [], can_edit: isSupervisor(req) });
    } catch (err) {
      console.error("Queue controls error:", err.message);
      res.status(500).json({ error: "Could not load queue controls." });
    }
  });

  router.post("/manager/queue-controls", supervisorOnly, async (req, res) => {
    try {
      const scope = String(req.body?.scope || "");
      if (!QUEUE_SCOPES.includes(scope)) {
        return res.status(400).json({ error: "Unknown queue." });
      }
      const paused = req.body?.paused === true;
      const message = String(req.body?.message || "").trim().slice(0, 200) || null;
      const { error } = await supabase.from("queue_controls").upsert({
        scope,
        paused,
        message: paused ? message : null,
        updated_by: req.manager.id,
        updated_at: new Date().toISOString(),
      });
      if (error) throw error;
      // History for the owner dashboard (ignore if the table isn't there yet)
      await supabase
        .from("queue_control_log")
        .insert({ scope, paused, message: paused ? message : null, manager_id: req.manager.id })
        .then(() => {}, () => {});
      data.clearControlsCache();
      console.log(`⏸️ Queue ${scope} ${paused ? "paused" : "resumed"} by ${req.manager.username}`);
      res.json({ success: true });
    } catch (err) {
      console.error("Queue control save error:", err.message);
      res.status(500).json({ error: "Could not update the queue." });
    }
  });

  // ---------------- MANAGER VIEW SETTINGS ----------------

  router.get("/manager/my-view", async (req, res) => {
    const scope = await data.viewScope(req.manager);
    res.json({
      role: req.manager.role,
      limited: !!scope,
      team_only: !!scope?.operatorIds,
      team_size: scope?.operatorIds ? scope.operatorIds.size : null,
      history_days: scope?.historyDays || null,
      max_rows: scope?.maxRows || null,
      can_see_managers: scope ? scope.canSeeManagers : true,
    });
  });

  router.get("/manager/supervisor/managers", supervisorOnly, async (req, res) => {
    try {
      const [{ data: managers, error }, { data: settings }, { data: team }] = await Promise.all([
        supabase
          .from("managers")
          .select("id, username, full_name, email, role, is_active")
          .order("username"),
        supabase.from("manager_view_settings").select("*"),
        supabase.from("manager_team_members").select("manager_id, operator_id"),
      ]);
      if (error) throw error;
      const settingsBy = new Map((settings || []).map((s) => [s.manager_id, s]));
      const teamBy = new Map();
      for (const t of team || []) {
        if (!teamBy.has(t.manager_id)) teamBy.set(t.manager_id, []);
        teamBy.get(t.manager_id).push(t.operator_id);
      }
      res.json({
        managers: (managers || []).map((m) => {
          const s = settingsBy.get(m.id);
          return {
            ...m,
            view: {
              team_only: s?.team_only || false,
              history_days: s?.history_days || null,
              max_rows: s?.max_rows || null,
              can_see_managers: s ? s.can_see_managers !== false : true,
            },
            operator_ids: teamBy.get(m.id) || [],
          };
        }),
      });
    } catch (err) {
      console.error("Supervisor managers error:", err.message);
      res.status(500).json({ error: "Could not load managers." });
    }
  });

  const intOrNull = (v, min, max) => {
    if (v === null || v === undefined || v === "") return null;
    const n = Number(v);
    return Number.isInteger(n) && n >= min && n <= max ? n : undefined;
  };

  router.put("/manager/supervisor/managers/:id/view", supervisorOnly, async (req, res) => {
    try {
      const { data: target } = await supabase
        .from("managers")
        .select("id, role")
        .eq("id", req.params.id)
        .maybeSingle();
      if (!target) return res.status(404).json({ error: "Manager not found." });
      if (["owner", "supervisor"].includes(target.role)) {
        return res.status(400).json({ error: "Owners and supervisors always see everything." });
      }

      const history_days = intOrNull(req.body?.history_days, 1, 3650);
      const max_rows = intOrNull(req.body?.max_rows, 10, 100000);
      if (history_days === undefined) {
        return res.status(400).json({ error: "History must be 1 to 3650 days, or empty." });
      }
      if (max_rows === undefined) {
        return res.status(400).json({ error: "Row limit must be 10 to 100000, or empty." });
      }

      const operatorIds = Array.isArray(req.body?.operator_ids)
        ? [...new Set(req.body.operator_ids.map(String))].slice(0, 2000)
        : [];

      const { error: setErr } = await supabase.from("manager_view_settings").upsert({
        manager_id: target.id,
        team_only: req.body?.team_only === true,
        history_days,
        max_rows,
        can_see_managers: req.body?.can_see_managers !== false,
        updated_by: req.manager.id,
        updated_at: new Date().toISOString(),
      });
      if (setErr) throw setErr;

      // Replace the team
      const { error: delErr } = await supabase
        .from("manager_team_members")
        .delete()
        .eq("manager_id", target.id);
      if (delErr) throw delErr;
      if (operatorIds.length) {
        const { error: insErr } = await supabase
          .from("manager_team_members")
          .insert(operatorIds.map((operator_id) => ({ manager_id: target.id, operator_id })));
        if (insErr) throw insErr;
      }

      data.clearScopeCache(target.id);
      res.json({ success: true });
    } catch (err) {
      console.error("Save manager view error:", err.message);
      res.status(500).json({ error: "Could not save these settings." });
    }
  });

  // ---------------- STAFF CHAT ----------------

  const chatLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    key: (req) => `staff-chat|${req.manager?.id || req.ip}`,
  });

  // Managers only reach their own thread; supervisors reach all
  function canUseThread(req, threadManagerId) {
    return isSupervisor(req) || req.manager.id === threadManagerId;
  }

  router.get("/manager/staff-chat/threads", async (req, res) => {
    try {
      if (!isSupervisor(req)) {
        return res.json({ threads: [{ manager_id: req.manager.id, username: "Supervisors" }] });
      }
      const [{ data: managers }, { data: msgs, error }] = await Promise.all([
        supabase
          .from("managers")
          .select("id, username, full_name, role")
          .not("role", "in", "(supervisor,owner)")
          .order("username"),
        supabase
          .from("staff_messages")
          .select("thread_manager_id, sender_manager_id, kind, body, created_at, read_at")
          .order("created_at", { ascending: false })
          .limit(2000),
      ]);
      if (error) throw error;
      const last = new Map();
      const unread = new Map();
      for (const m of msgs || []) {
        if (!last.has(m.thread_manager_id)) last.set(m.thread_manager_id, m);
        // Unread for supervisors = sent by the manager, not yet read
        if (!m.read_at && m.sender_manager_id === m.thread_manager_id) {
          unread.set(m.thread_manager_id, (unread.get(m.thread_manager_id) || 0) + 1);
        }
      }
      const threads = (managers || []).map((m) => ({
        manager_id: m.id,
        username: m.username,
        full_name: m.full_name,
        role: m.role,
        last_message: last.get(m.id) || null,
        unread: unread.get(m.id) || 0,
      }));
      threads.sort(
        (a, b) =>
          new Date(b.last_message?.created_at || 0) - new Date(a.last_message?.created_at || 0),
      );
      res.json({ threads });
    } catch (err) {
      console.error("Staff threads error:", err.message);
      res.status(500).json({ error: "Could not load chats." });
    }
  });

  router.get("/manager/staff-chat/unread", async (req, res) => {
    try {
      let q = supabase
        .from("staff_messages")
        .select("id", { count: "exact", head: true })
        .is("read_at", null);
      if (isSupervisor(req)) {
        // Messages from managers (sender is the thread owner)
        const { data: rows } = await supabase
          .from("staff_messages")
          .select("thread_manager_id, sender_manager_id")
          .is("read_at", null)
          .limit(5000);
        const count = (rows || []).filter((r) => r.sender_manager_id === r.thread_manager_id).length;
        return res.json({ unread: count });
      }
      q = q.eq("thread_manager_id", req.manager.id).neq("sender_manager_id", req.manager.id);
      const { count } = await q;
      res.json({ unread: count || 0 });
    } catch (err) {
      console.error("Staff unread error:", err.message);
      res.json({ unread: 0 });
    }
  });

  router.get("/manager/staff-chat/:managerId", async (req, res) => {
    try {
      const threadId = req.params.managerId;
      if (!canUseThread(req, threadId)) {
        return res.status(403).json({ error: "You can only open your own chat." });
      }
      const { data: msgs, error } = await supabase
        .from("staff_messages")
        .select("id, sender_manager_id, kind, body, created_at, read_at")
        .eq("thread_manager_id", threadId)
        .order("created_at", { ascending: true })
        .limit(500);
      if (error) throw error;

      const senderIds = [...new Set((msgs || []).map((m) => m.sender_manager_id).filter(Boolean))];
      const { data: senders } = senderIds.length
        ? await supabase.from("managers").select("id, username, role").in("id", senderIds)
        : { data: [] };
      const byId = new Map((senders || []).map((s) => [s.id, s]));

      // Mark the other side's messages as read
      const now = new Date().toISOString();
      let mark = supabase
        .from("staff_messages")
        .update({ read_at: now })
        .eq("thread_manager_id", threadId)
        .is("read_at", null);
      mark = isSupervisor(req) && req.manager.id !== threadId
        ? mark.eq("sender_manager_id", threadId)
        : mark.neq("sender_manager_id", req.manager.id);
      await mark;

      res.json({
        messages: (msgs || []).map((m) => ({
          ...m,
          mine: m.sender_manager_id === req.manager.id,
          sender: byId.get(m.sender_manager_id) || null,
        })),
      });
    } catch (err) {
      console.error("Staff chat load error:", err.message);
      res.status(500).json({ error: "Could not load messages." });
    }
  });

  router.post("/manager/staff-chat/:managerId", chatLimiter, async (req, res) => {
    try {
      const threadId = req.params.managerId;
      if (!canUseThread(req, threadId)) {
        return res.status(403).json({ error: "You can only write in your own chat." });
      }
      const body = String(req.body?.body || "").trim().slice(0, 4000);
      if (!body) return res.status(400).json({ error: "Write a message first." });
      const kind = req.body?.kind === "report" ? "report" : "message";

      const { data: target } = await supabase
        .from("managers")
        .select("id, role")
        .eq("id", threadId)
        .maybeSingle();
      if (!target || ["owner", "supervisor"].includes(target.role)) {
        return res.status(404).json({ error: "Chat not found." });
      }

      const { data: msg, error } = await supabase
        .from("staff_messages")
        .insert({ thread_manager_id: threadId, sender_manager_id: req.manager.id, kind, body })
        .select("id, sender_manager_id, kind, body, created_at, read_at")
        .single();
      if (error) throw error;
      res.json({ message: { ...msg, mine: true, sender: { id: req.manager.id, username: req.manager.username, role: req.manager.role } } });
    } catch (err) {
      console.error("Staff chat send error:", err.message);
      res.status(500).json({ error: "Could not send the message." });
    }
  });

  return router;
}

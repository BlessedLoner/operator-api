// ==========================================
// SUPERVISOR CONTROLS: queue pause + what each manager may see
// ==========================================

export const QUEUE_SCOPES = ["all", "regular", "stopped", "poke", "outreach"];
const CACHE_MS = 10 * 1000;

// ---------------- pure helpers (unit-tested) ----------------

// Is new work paused for this operator type?
export function pauseFor(controls, operatorType) {
  const all = controls?.all;
  if (all?.paused) return { paused: true, message: all.message || null };
  const own = controls?.[operatorType];
  if (own?.paused) return { paused: true, message: own.message || null };
  return { paused: false, message: null };
}

// Earliest date (YYYY-MM-DD) a manager may see, or null for no limit
export function historyFloor(historyDays, now = new Date()) {
  const days = Number(historyDays);
  if (!Number.isInteger(days) || days < 1) return null;
  const d = new Date(now);
  d.setUTCHours(0, 0, 0, 0);
  d.setUTCDate(d.getUTCDate() - (days - 1));
  return d.toISOString().slice(0, 10);
}

// Later of the requested start date and the allowed floor
export function clampStartDate(requested, floor) {
  if (!floor) return requested || "";
  if (!requested) return floor;
  const r = String(requested).slice(0, 10);
  return r < floor ? floor : r;
}

// Trim a paged list response to the first maxRows rows overall
export function capPagedBody(body, { maxRows, page, pageSize, listKey }) {
  if (!maxRows || !body || typeof body !== "object" || !Array.isArray(body[listKey])) {
    return body;
  }
  const start = (Math.max(1, page) - 1) * pageSize;
  const room = Math.max(0, maxRows - start);
  const out = { ...body, [listKey]: body[listKey].slice(0, room) };
  if (typeof body.total === "number") {
    out.total = Math.min(body.total, maxRows);
    if ("totalPages" in body) out.totalPages = Math.ceil(out.total / pageSize);
  }
  return out;
}

// ---------------- data access ----------------

export function createSupervisorData(supabase) {
  let controlsCache = { at: 0, value: null };
  const scopeCache = new Map();

  async function loadControls() {
    if (controlsCache.value && Date.now() - controlsCache.at < CACHE_MS) {
      return controlsCache.value;
    }
    const { data, error } = await supabase
      .from("queue_controls")
      .select("scope, paused, message, updated_at");
    // Table missing (SQL not run yet) or error: never block work
    const value = {};
    if (!error) for (const row of data || []) value[row.scope] = row;
    controlsCache = { at: Date.now(), value };
    return value;
  }

  async function queuePause(operatorType) {
    try {
      return pauseFor(await loadControls(), operatorType);
    } catch {
      return { paused: false, message: null };
    }
  }

  function clearControlsCache() {
    controlsCache = { at: 0, value: null };
  }

  // What this manager may see. null = everything (supervisors, and
  // managers without settings, exactly like before).
  async function viewScope(manager) {
    if (!manager || ["owner", "supervisor"].includes(manager.role)) return null;
    const hit = scopeCache.get(manager.id);
    if (hit && Date.now() - hit.at < CACHE_MS) return hit.value;

    let value = null;
    try {
      const { data: s, error } = await supabase
        .from("manager_view_settings")
        .select("team_only, history_days, max_rows, can_see_managers")
        .eq("manager_id", manager.id)
        .maybeSingle();
      if (!error && s) {
        let operatorIds = null;
        if (s.team_only) {
          const { data: team } = await supabase
            .from("manager_team_members")
            .select("operator_id")
            .eq("manager_id", manager.id);
          operatorIds = new Set((team || []).map((t) => t.operator_id));
        }
        value = {
          operatorIds,
          historyDays: s.history_days || null,
          maxRows: s.max_rows || null,
          canSeeManagers: s.can_see_managers !== false,
        };
      }
    } catch {
      value = null;
    }
    scopeCache.set(manager.id, { at: Date.now(), value });
    return value;
  }

  function clearScopeCache(managerId) {
    if (managerId) scopeCache.delete(managerId);
    else scopeCache.clear();
  }

  return { queuePause, clearControlsCache, viewScope, clearScopeCache };
}

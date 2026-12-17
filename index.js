import express from "express";
import cors from "cors";
import bcrypt from "bcrypt";
import dotenv from "dotenv";
import { createClient } from "@supabase/supabase-js";
import { createPaystackRouter } from "./src/routes/paystack.js";
import { createFlutterwaveRouter } from "./src/routes/flutterwave.js";
import { getActiveProvider } from "./src/lib/checkout.js";
import { createAuth, rateLimit, orFilterLike } from "./src/auth.js";
import { sendNewMessageEmail } from "./src/services/emailService.js";
import { wantsEmail, unsubscribeUrl } from "./src/lib/emailPrefs.js";
import { createEmailPrefsRouter } from "./src/routes/emailPrefs.js";
import { createProfileStudioRouter } from "./src/routes/profileStudio.js";
import { createProfileLikesRouter } from "./src/routes/profileLikes.js";
import { createSupervisorRouter } from "./src/routes/supervisor.js";
import { createOwnerRouter } from "./src/routes/owner.js";
import { createPresenceRouter } from "./src/routes/presence.js";
import {
  createSupervisorData,
  capPagedBody,
  clampStartDate,
  historyFloor,
} from "./src/lib/supervisor.js";
// ✅ Add this:
import {
  maskUserMessage,
  validateOperatorMessage,
  maskMessagesForOperator,
  maskMessageForOperator,
} from "./src/services/messageMaskingService.js";

dotenv.config();

const app = express();

// Railway sits behind a proxy: trust the first hop so req.ip is the client.
app.set("trust proxy", 1);
app.disable("x-powered-by");

// ✅ CORS: only allow the real front-end origins (comma-separated list in
// CORS_ORIGINS, e.g. "https://strippals.com,https://operators.strippals.com").
const CORS_ORIGINS = (process.env.CORS_ORIGINS || "")
  .split(",")
  .map((o) => o.trim().replace(/\/$/, ""))
  .filter(Boolean);

if (CORS_ORIGINS.length === 0) {
  console.warn(
    "⚠️ CORS_ORIGINS is not set - allowing ALL origins. Set it in production!",
  );
}

app.use(
  cors({
    origin: CORS_ORIGINS.length === 0 ? true : CORS_ORIGINS,
    methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  }),
);

// ✅ Paystack signs the raw body too (HMAC-SHA512), so keep it raw
app.use(
  "/payments/paystack/webhook",
  express.raw({ type: "application/json" }),
);

app.use(express.json());

// ✅ Supabase service-role client (server-only)
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
);

const serviceSupabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  {
    auth: {
      autoRefreshToken: false,
      persistSession: false,
    },
  },
);

console.log("🔐 Supabase backend client initialized");

const {
  signOperatorToken,
  requireOperator,
  requireManager,
  requireRole,
  requireSiteAdmin,
  verifySupabaseUser,
  getBearerToken,
} = createAuth(supabase);

// Columns that are safe to send to the manager app (NEVER password_hash)
// Never send password hashes to any client (columns are fetched with *
// so a missing optional column can never break a page).
const withoutSecrets = (row) => {
  if (!row || typeof row !== "object") return row;
  const { password_hash, password, ...rest } = row;
  return rest;
};
const MANAGER_ROLES = ["owner", "supervisor", "admin", "manager", "viewer"];

// Only the owner creates or changes owners; only supervisors (or the
// owner) create or change supervisors. Returns true (and sends 403)
// when the request must stop.
async function blockSupervisorChange(req, res, { targetId, newRole } = {}) {
  const actor = req.manager?.role;
  if (actor === "owner") return false;
  const allowed = (role) =>
    role === "owner" ? false : role === "supervisor" ? actor === "supervisor" : true;

  if (newRole && !allowed(newRole)) {
    res.status(403).json({
      error: newRole === "owner"
        ? "Only the owner can make owners."
        : "Only a supervisor can make supervisors.",
    });
    return true;
  }
  if (targetId) {
    const { data } = await supabase
      .from("managers")
      .select("role")
      .eq("id", targetId)
      .maybeSingle();
    if (data && !allowed(data.role)) {
      res.status(403).json({
        error: data.role === "owner"
          ? "Only the owner can change the owner account."
          : "Only a supervisor can change a supervisor.",
      });
      return true;
    }
  }
  return false;
}

// Login brute-force protection: 10 attempts per 15 min per IP + username
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  key: (req) =>
    `${req.ip}|${String(req.body?.username || req.body?.email || "").toLowerCase()}`,
});

// ✅ Operator photo sending is paused unless explicitly re-enabled
// (set PRIVATE_PHOTOS_ENABLED=true to turn it back on)
const PRIVATE_PHOTOS_ENABLED = process.env.PRIVATE_PHOTOS_ENABLED === "true";
const PHOTOS_PAUSED_MESSAGE = "Photo sending is currently paused.";

console.log("📷 Private photo sending enabled:", PRIVATE_PHOTOS_ENABLED);
console.log("🔐 Using service role:", !!process.env.SUPABASE_SERVICE_ROLE_KEY);

app.get("/", (_req, res) => {
  res.send("Operator API running");
});

// ==========================
// AUTH GUARDS (must be registered before the routes below)
// ==========================
// Operator / stopped / poker routes: signed operator token required
// (operator_id is taken from the token, see src/auth.js).
const operatorGuard = (req, res, next) =>
  req.path === "/login" ? next() : requireOperator(req, res, next);
app.use("/operator", operatorGuard);
app.use("/stopped", requireOperator);
app.use("/poker", requireOperator);

// Manager app routes: verified Supabase session + active managers row
app.use("/manager", requireManager);

// What this manager may see (set by supervisors). req.viewScope is null
// for supervisors and for managers with no settings (see everything).
const supervisorData = createSupervisorData(supabase);
const LIST_ROUTES = {
  "/conversations": "conversations",
  "/messages": "messages",
};
app.use("/manager", async (req, res, next) => {
  if (!req.manager) return next();
  const scope = await supervisorData.viewScope(req.manager);
  req.viewScope = scope;
  if (!scope) return next();

  if (req.method === "GET" && req.path === "/managers" && !scope.canSeeManagers) {
    return res.status(403).json({ error: "You don't have access to the managers list." });
  }

  const listKey = LIST_ROUTES[req.path];
  if (req.method === "GET" && listKey) {
    // History limit: never earlier than the allowed first day
    const floor = historyFloor(scope.historyDays);
    if (floor) {
      const query = {
        ...req.query,
        startDate: clampStartDate(req.query.startDate, floor),
      };
      Object.defineProperty(req, "query", {
        value: query,
        writable: true,
        configurable: true,
        enumerable: true,
      });
    }
    // Row limit: trim the list and totals
    if (scope.maxRows) {
      const page = Math.max(1, parseInt(req.query.page) || 1);
      const pageSize = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));
      const json = res.json.bind(res);
      res.json = (body) =>
        json(capPagedBody(body, { maxRows: scope.maxRows, page, pageSize, listKey }));
    }
  }
  next();
});

// Operator ids a team-limited manager may see (null = all)
const teamOperatorIds = (req) =>
  req.viewScope?.operatorIds ? [...req.viewScope.operatorIds] : null;

// Reply used by "get next work" routes while a supervisor has paused it
async function pausedReply(operatorType, extra) {
  const pause = await supervisorData.queuePause(operatorType);
  if (!pause.paused) return null;
  return {
    ...extra,
    paused: true,
    message: pause.message || "The queue is paused by a supervisor.",
  };
}

// Site admin routes (city management, user list)
app.use("/admin", requireSiteAdmin);

const managerOrAdmin = requireRole("admin", "manager");
const adminOnly = requireRole("admin");

// ============================================================
// ADMIN USERS ENDPOINT
// Returns user profile + credits + Supabase Auth email
// ============================================================

app.get("/admin/users", async (req, res) => {
  try {
    console.log("👑 Admin users request received");

    // --------------------------------------------------------
    // 1. Get user profiles
    // --------------------------------------------------------

    const { data: profiles, error: profilesError } = await supabase
      .from("user_profiles")
      .select(
        `
        id,
        user_id,
        display_name,
        age,
        gender,
        bio,
        city,
        state,
        country,
        height,
        body_type,
        eye_color,
        hair_color,
        marital_status,
        profile_img,
        interests,
        role,
        created_at
      `,
      )
      .order("created_at", { ascending: false });

    if (profilesError) {
      console.error("❌ Failed to fetch user profiles:", profilesError);

      return res.status(500).json({
        success: false,
        error: profilesError.message,
      });
    }

    // --------------------------------------------------------
    // 2. Get credits
    // --------------------------------------------------------

    const { data: credits, error: creditsError } = await serviceSupabase.from(
      "credits",
    ).select(`
        user_id,
        balance,
        created_at
      `);

    if (creditsError) {
      console.error("❌ Failed to fetch credits:", creditsError);

      return res.status(500).json({
        success: false,
        error: creditsError.message,
      });
    }

    // --------------------------------------------------------
    // 3. Create quick credit lookup
    // --------------------------------------------------------

    const creditMap = new Map();

    for (const credit of credits || []) {
      creditMap.set(credit.user_id, {
        balance: credit.balance,
        created_at: credit.created_at,
      });
    }

    // --------------------------------------------------------
    // 4. Get Supabase Auth users
    // --------------------------------------------------------

    let authUsers = [];
    let authPage = 1;
    const authPerPage = 1000;

    while (true) {
      const { data: authData, error: authError } =
        await supabase.auth.admin.listUsers({
          page: authPage,
          perPage: authPerPage,
        });

      if (authError) {
        console.error("❌ Failed to fetch Auth users:", authError);

        return res.status(500).json({
          success: false,
          error: authError.message,
        });
      }

      const pageUsers = authData?.users || [];

      authUsers.push(...pageUsers);

      if (pageUsers.length < authPerPage) {
        break;
      }

      authPage++;
    }

    // --------------------------------------------------------
    // 5. Create Auth email lookup
    // --------------------------------------------------------

    const authMap = new Map();

    for (const authUser of authUsers) {
      authMap.set(authUser.id, {
        email: authUser.email || null,
      });
    }

    // --------------------------------------------------------
    // 6. Combine everything
    // --------------------------------------------------------

    const users = (profiles || []).map((profile) => {
      const credit = creditMap.get(profile.id);
      const authUser = authMap.get(profile.user_id);

      return {
        ...profile,

        email: authUser?.email || null,

        credits: credit
          ? {
              balance: credit.balance,
              created_at: credit.created_at,
            }
          : null,
      };
    });

    console.log(`✅ Admin users loaded: ${users.length}`);

    return res.json({
      success: true,
      users,
      count: users.length,
    });
  } catch (err) {
    console.error("❌ Admin users endpoint error:", err);

    return res.status(500).json({
      success: false,
      error: err.message,
    });
  }
});

// Suspend / unsuspend a member (site admins only, via the /admin guard).
// Browsers can't change user_profiles.role themselves (blocked by a
// database trigger), so the admin page calls this instead. Only "user" and
// "suspended" are accepted, so this can never be used to create an admin.
app.post("/admin/users/:profileId/status", async (req, res) => {
  try {
    const { profileId } = req.params;
    const { status } = req.body || {};

    if (!["user", "suspended"].includes(status)) {
      return res.status(400).json({ error: "Status must be 'user' or 'suspended'" });
    }

    const { data: target, error: findError } = await supabase
      .from("user_profiles")
      .select("id, role")
      .eq("id", profileId)
      .maybeSingle();

    if (findError) throw findError;
    if (!target) return res.status(404).json({ error: "User not found" });
    if (target.role === "admin") {
      return res.status(403).json({ error: "Admins can't be suspended here" });
    }

    const { error: updateError } = await supabase
      .from("user_profiles")
      .update({ role: status })
      .eq("id", profileId);

    if (updateError) throw updateError;

    return res.json({ success: true, role: status });
  } catch (err) {
    console.error("Admin user status error:", err);
    return res.status(500).json({ error: "Could not update the user" });
  }
});

// Requires either an admin manager session or the CRON_SECRET header.
const requireShuffleAccess = async (req, res, next) => {
  const cronSecret = process.env.CRON_SECRET;
  const provided = req.headers["x-cron-secret"];
  if (cronSecret && cronSecret.length >= 16 && provided === cronSecret) {
    return next();
  }
  return requireManager(req, res, () => adminOnly(req, res, next));
};

app.get("/shuffle-profiles", requireShuffleAccess, async (req, res) => {
  try {
    console.log("🔀 Starting weighted profile shuffle...");

    const { data: profiles, error } = await supabase
      .from("fictional_profiles")
      .select("id, created_at")
      .eq("is_deleted", false)
      .order("created_at", { ascending: false });

    if (error) throw error;

    if (!profiles || profiles.length === 0) {
      return res.status(404).json({
        success: false,
        message: "No profiles found",
      });
    }

    // Fisher-Yates shuffle
    const shuffle = (arr) => {
      const copy = [...arr];

      for (let i = copy.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [copy[i], copy[j]] = [copy[j], copy[i]];
      }

      return copy;
    };

    const total = profiles.length;

    const newestCount = Math.floor(total * 0.6);
    const middleCount = Math.floor(total * 0.25);

    const newest = profiles.slice(0, newestCount);
    const middle = profiles.slice(newestCount, newestCount + middleCount);
    const oldest = profiles.slice(newestCount + middleCount);

    const finalOrder = [
      ...shuffle(newest),
      ...shuffle(middle),
      ...shuffle(oldest),
    ];

    for (let i = 0; i < finalOrder.length; i++) {
      const { error: updateError } = await supabase
        .from("fictional_profiles")
        .update({
          shuffle_order: i + 1,
        })
        .eq("id", finalOrder[i].id);

      if (updateError) {
        console.error(`Failed updating ${finalOrder[i].id}`, updateError);
      }
    }

    console.log(`✅ Successfully reordered ${finalOrder.length} profiles`);

    res.json({
      success: true,
      shuffled: finalOrder.length,
    });
  } catch (err) {
    console.error(err);

    res.status(500).json({
      success: false,
      error: err.message,
    });
  }
});

// ==========================
// OPERATOR ROUTES
// ==========================

// Load conversations
app.get("/operator/conversations", async (req, res) => {
  const { data, error } = await supabase
    .from("conversations")
    .select(
      `
      id,
      created_at,
      user_profiles!conversations_user_id_fkey (

        id,
        display_name
      ),
      fictional_profiles (
        id,
        display_name
      )
    `,
    )
    .order("created_at", { ascending: false });

  if (error) {
    console.error("Supabase error:", error);
    return res.status(500).json({ error: error.message });
  }

  res.json(
    data.map((c) => ({
      conversation_id: c.id,
      created_at: c.created_at,
      user_profiles: c.user_profiles,
      fictional_profiles: c.fictional_profiles,
    })),
  );
});

// Get next conversation for regular operator
app.post("/operator/next-conversation", async (req, res) => {
  try {
    const { operator_id } = req.body;

    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    // Get operator type
    const { data: operator, error: opError } = await supabase
      .from("operator_accounts")
      .select("operator_type, is_active")
      .eq("id", operator_id)
      .single();

    if (opError || !operator) {
      return res.status(404).json({ error: "Operator not found" });
    }

    if (!operator.is_active) {
      return res.status(403).json({ error: "Account deactivated" });
    }

    if (operator.operator_type !== "regular") {
      return res.status(403).json({ error: "Not a regular operator" });
    }

    const pausedNext = await pausedReply("regular", { assigned: false });
    if (pausedNext) return res.json(pausedNext);

    // Clean up expired assignments
    await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false,
      })
      .eq("status", "assigned")
      .lt("expires_at", new Date().toISOString());

    // Check if operator already has an active conversation
    const { data: existingAssignment } = await supabase
      .from("message_queue")
      .select("*")
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .maybeSingle();

    if (existingAssignment) {
      // Get conversation details
      const { data: conversation } = await supabase
        .from("conversations")
        .select(
          `
          *,
          user_profiles!conversations_user_id_fkey (*),
          fictional_profiles!conversations_fictional_profile_id_fkey (*)
        `,
        )
        .eq("id", existingAssignment.conversation_id)
        .single();

      const { data: messages } = await supabase
        .from("messages")
        .select("*")
        .eq("conversation_id", existingAssignment.conversation_id)
        .eq("is_read", false)
        .eq("sender_type", "real_user")
        .order("created_at", { ascending: true });

      const operatorMessages = maskMessagesForOperator(messages || []);

      return res.json({
        assigned: true,
        assignmentId: existingAssignment.id,
        conversationId: conversation.id,
        userProfile: conversation.user_profiles,
        fictionalProfile: conversation.fictional_profiles,
        messages: operatorMessages,
        expiresAt: existingAssignment.expires_at,
      });
    }

    // Get pending messages
    const { data: pendingMessages, error: pendingError } = await supabase
      .from("message_queue")
      .select(
        `
        *,
        conversations!inner (
          id,
          user_profiles!conversations_user_id_fkey (*),
          fictional_profiles!conversations_fictional_profile_id_fkey (*)
        )
      `,
      )
      .eq("status", "pending")
      .eq("conversation_assigned", false)
      .order("created_at", { ascending: true })
      .limit(1);

    if (pendingError) throw pendingError;

    if (!pendingMessages || pendingMessages.length === 0) {
      return res.json({
        assigned: false,
        message: "No conversations available",
      });
    }

    const selectedMessage = pendingMessages[0];

    const expiresAt = new Date(Date.now() + 5 * 60 * 1000);

    const { data: updated, error: updateError } = await supabase
      .from("message_queue")
      .update({
        status: "assigned",
        assigned_operator_id: operator_id,
        assigned_at: new Date().toISOString(),
        expires_at: expiresAt.toISOString(),
        conversation_assigned: true,
      })
      .eq("id", selectedMessage.id)
      .select()
      .single();

    if (updateError) throw updateError;

    // Mark all messages from this conversation as assigned
    await supabase
      .from("message_queue")
      .update({ conversation_assigned: true })
      .eq("conversation_id", selectedMessage.conversation_id)
      .eq("status", "pending");

    const { data: messages } = await supabase
      .from("messages")
      .select("*")
      .eq("conversation_id", selectedMessage.conversation_id)
      .eq("is_read", false)
      .eq("sender_type", "real_user")
      .order("created_at", { ascending: true });

    const operatorMessages = maskMessagesForOperator(messages || []);

    res.json({
      assigned: true,
      assignmentId: updated.id,
      conversationId: selectedMessage.conversation_id,
      userProfile: selectedMessage.conversations.user_profiles,
      fictionalProfile: selectedMessage.conversations.fictional_profiles,
      messages: operatorMessages,
      expiresAt: expiresAt.toISOString(),
    });
  } catch (err) {
    console.error("Next conversation error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Load messages
app.get("/operator/conversations/:id/messages", async (req, res) => {
  try {
    const { id } = req.params;
    const { since } = req.query;

    let query = supabase
      .from("messages")
      .select("*")
      .eq("conversation_id", id)
      .order("created_at");

    // Polling: only messages at/after the last one the operator already has
    if (since && !Number.isNaN(Date.parse(since))) {
      query = query.gte("created_at", new Date(since).toISOString());
    }

    const { data, error } = await query;

    if (error) {
      console.error("Operator messages fetch error:", error);

      return res.status(500).json({
        error: error.message,
      });
    }

    const operatorMessages = maskMessagesForOperator(data || []);

    res.json(operatorMessages);
  } catch (err) {
    console.error("Operator messages endpoint error:", err);

    res.status(500).json({
      error: err.message,
    });
  }
});

// Get next pending conversation for STOPPED operators only
app.get("/stopped/next-conversation", async (req, res) => {
  try {
    const { operator_id } = req.query;

    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    // ✅ Verify this is a STOPPED operator
    const { data: operator, error: opError } = await supabase
      .from("operator_accounts")
      .select("operator_type, is_active")
      .eq("id", operator_id)
      .single();

    if (opError || !operator) {
      return res.status(404).json({ error: "Operator not found" });
    }

    // ✅ ONLY stopped operators can use this endpoint
    if (operator.operator_type !== "stopped") {
      return res.status(403).json({
        error: "This endpoint is only for stopped operators",
        operator_type: operator.operator_type,
      });
    }

    const pausedStopped = await pausedReply("stopped", { hasConversation: false });
    if (pausedStopped) return res.json(pausedStopped);

    const STOPPED_SELECT = `
        *,
        user_profiles!inner (*),
        fictional_profiles!inner (*)
      `;

    // Already holding one? Give the same one back (refresh, second tab)
    const { data: mine, error: mineError } = await supabase
      .from("stopped_queue")
      .select(STOPPED_SELECT)
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .order("assigned_at", { ascending: true })
      .limit(1);
    if (mineError) throw mineError;
    if (mine?.length) {
      const held = mine[0];
      return res.json({
        hasConversation: true,
        queueId: held.id,
        conversationId: held.conversation_id,
        userProfile: held.user_profiles,
        fictionalProfile: held.fictional_profiles,
        expiresAt: held.expires_at,
      });
    }

    // Get pending stopped conversations (inactive for 48+ hours)
    const { data: candidates, error: pendingError } = await supabase
      .from("stopped_queue")
      .select(STOPPED_SELECT)
      .eq("status", "pending")
      .order("created_at", { ascending: true })
      .limit(5);

    if (pendingError) throw pendingError;

    // Claim the first one still waiting; another operator may win a race
    for (const pending of candidates || []) {
      const expiresAt = new Date();
      expiresAt.setMinutes(expiresAt.getMinutes() + 5);

      const { data: rows, error: updateError } = await supabase
        .from("stopped_queue")
        .update({
          status: "assigned",
          assigned_operator_id: operator_id,
          assigned_at: new Date().toISOString(),
          expires_at: expiresAt.toISOString(),
        })
        .eq("id", pending.id)
        .eq("status", "pending")
        .select();

      if (updateError) throw updateError;
      if (!rows?.length) continue;

      return res.json({
        hasConversation: true,
        queueId: rows[0].id,
        conversationId: rows[0].conversation_id,
        userProfile: pending.user_profiles,
        fictionalProfile: pending.fictional_profiles,
        expiresAt: expiresAt.toISOString(),
      });
    }

    res.json({
      hasConversation: false,
      message: "No stopped conversations available",
    });
  } catch (err) {
    console.error("Stopped next conversation error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/operator/login", loginLimiter, async (req, res) => {
  try {
    // Phones often add a trailing space or autofill whitespace
    const username = String(req.body?.username || "").trim();
    const { password } = req.body || {};

    if (!username || !password) {
      return res.status(400).json({ error: "Missing credentials" });
    }

    const { data: operator, error } = await supabase
      .from("operator_accounts")
      .select(
        "id, username, role, operator_type, full_name, email, is_active, password_hash",
      )
      .eq("username", username)
      .single();

    if (error || !operator) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    // Check if account is active
    if (!operator.is_active) {
      return res
        .status(401)
        .json({ error: "Account deactivated. Please contact support." });
    }

    const validPassword = await bcrypt.compare(
      password,
      operator.password_hash,
    );

    if (!validPassword) {
      return res.status(401).json({ error: "Invalid credentials" });
    }

    // Update last login
    await supabase
      .from("operator_accounts")
      .update({ last_login: new Date().toISOString() })
      .eq("id", operator.id);

    let token;
    try {
      token = signOperatorToken(operator);
    } catch (e) {
      console.error("Operator token error:", e.message);
      return res
        .status(500)
        .json({ error: "Login temporarily unavailable. Contact support." });
    }

    // ✅ Include operator_type in the response
    res.json({
      token,
      id: operator.id,
      username: operator.username,
      role: operator.role,
      operator_type: operator.operator_type, // ✅ ADD THIS
      full_name: operator.full_name,
      email: operator.email,
    });
  } catch (err) {
    console.error("Operator login error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Logging out frees this device's hold on conversations, so the same
// operator can carry on from another device straight away.
app.post("/operator/release-device", async (req, res) => {
  try {
    const deviceId = req.body?.device_id;
    if (!deviceId) return res.status(400).json({ error: "device_id required" });

    const { error } = await supabase
      .from("conversations")
      .update({ active_operator_device: null })
      .eq("active_operator_id", req.operator.id)
      .eq("active_operator_device", deviceId);

    if (error) throw error;
    res.json({ success: true });
  } catch (err) {
    console.error("Release device error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Current operator (from the verified token)
app.get("/operator/me", (req, res) => {
  const { id, username, role, operator_type } = req.operator;
  res.json({ id, username, role, operator_type });
});

// ==========================
// OPERATOR STATISTICS ENDPOINTS
// ==========================

// Get operator statistics (messages today, monthly, last 12 days)
app.get("/operator/stats", async (req, res) => {
  try {
    const operatorId = req.query.operator_id;
    if (!operatorId) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    console.log("📊 Fetching stats for operator:", operatorId);

    const now = new Date();

    // Reset time is 1am TODAY
    const todayReset = new Date(now);

    // If current time is before 1AM,
    // use PREVIOUS DAY 1AM as reset point
    if (now.getHours() < 1) {
      todayReset.setDate(todayReset.getDate() - 1);
    }

    todayReset.setHours(1, 0, 0, 0);

    const resetTimeUTC = todayReset.toISOString();

    // Get today's message count for THIS SPECIFIC operator
    const { count: messagesToday, error: todayError } = await supabase
      .from("messages")
      .select("*", { count: "exact", head: true })
      .eq("sender_type", "fictional")
      .not("operator_id", "is", null)
      .eq("operator_id", operatorId) // ✅ FILTER BY OPERATOR
      .gte("created_at", resetTimeUTC);

    if (todayError) throw todayError;

    // Get current month message count for THIS operator
    const currentMonthStart = new Date(now.getFullYear(), now.getMonth(), 1);
    currentMonthStart.setHours(0, 0, 0, 0);
    const { count: currentMonth, error: currentError } = await supabase
      .from("messages")
      .select("*", { count: "exact", head: true })
      .eq("sender_type", "fictional")

      .not("operator_id", "is", null)
      .eq("operator_id", operatorId) // ✅ FILTER BY OPERATOR
      .gte("created_at", currentMonthStart.toISOString());

    if (currentError) throw currentError;

    // Get last month message count for THIS operator
    const lastMonthStart = new Date(now.getFullYear(), now.getMonth() - 1, 1);
    lastMonthStart.setHours(0, 0, 0, 0);
    const lastMonthEnd = new Date(now.getFullYear(), now.getMonth(), 0);
    lastMonthEnd.setHours(23, 59, 59, 999);

    const { count: lastMonth, error: lastError } = await supabase
      .from("messages")
      .select("*", { count: "exact", head: true })
      .eq("sender_type", "fictional")
      .not("operator_id", "is", null)
      .eq("operator_id", operatorId) // ✅ FILTER BY OPERATOR
      .gte("created_at", lastMonthStart.toISOString())
      .lte("created_at", lastMonthEnd.toISOString());

    if (lastError) throw lastError;

    // Get last 12 days message activity for THIS operator
    const last12Days = [];
    for (let i = 11; i >= 0; i--) {
      const dayStart = new Date(now);
      dayStart.setDate(now.getDate() - i);
      dayStart.setHours(0, 0, 0, 0);

      const dayEnd = new Date(dayStart);
      dayEnd.setHours(23, 59, 59, 999);

      const { count, error } = await supabase
        .from("messages")
        .select("*", { count: "exact", head: true })
        .eq("sender_type", "fictional")
        .not("operator_id", "is", null)
        .eq("operator_id", operatorId) // ✅ FILTER BY OPERATOR
        .gte("created_at", dayStart.toISOString())
        .lte("created_at", dayEnd.toISOString());

      if (error) throw error;

      last12Days.push({
        date: dayStart.toISOString().split("T")[0],
        count: count || 0,
      });
    }

    // Get total processed messages for THIS operator
    const { count: processed, error: processedError } = await supabase
      .from("messages")
      .select("*", { count: "exact", head: true })
      .eq("sender_type", "fictional")
      .not("operator_id", "is", null)
      .eq("operator_id", operatorId); // ✅ FILTER BY OPERATOR

    if (processedError) throw processedError;

    res.json({
      messagesToday: messagesToday || 0,
      currentMonth: currentMonth || 0,
      lastMonth: lastMonth || 0,
      last12Days,
      processed: processed || 0,
      pending: 0,
      operatorName: req.query.operator_name || "Operator",
    });
  } catch (err) {
    console.error("Stats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// OPERATOR QUEUE & DISTRIBUTION ENDPOINTS
// ==========================
// Get operator's current assigned message (for waiting room)
app.get("/operator/current-message", async (req, res) => {
  try {
    const { operator_id, device_id } = req.query;

    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    // First, clean up any expired assignments for THIS operator
    const { data: expiredAssignments, error: expiredError } = await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false, // otherwise it is never handed out again
      })
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .lt("expires_at", new Date().toISOString())
      .select();

    if (expiredError) {
      console.error("Expired cleanup error:", expiredError);
    } else if (expiredAssignments?.length > 0) {
      console.log(
        `🔄 Released ${expiredAssignments.length} expired assignments for operator ${operator_id}`,
      );

      // 🔥 CRITICAL FIX: Clear conversation ownership for expired assignments
      const conversationIds = expiredAssignments
        .map((m) => m.conversation_id)
        .filter(Boolean);
      if (conversationIds.length > 0) {
        await supabase
          .from("conversations")
          .update({
            active_operator_id: null,
            active_operator_device: null,
            active_operator_at: null,
          })
          .in("id", conversationIds);
        console.log(
          `✅ Cleared ownership for ${conversationIds.length} expired conversations`,
        );
      }
    }

    // Update operator session
    await supabase.from("operator_sessions").upsert({
      operator_id: operator_id,
      status: "online",
      last_heartbeat: new Date().toISOString(),
    });

    // Check if operator has an active assigned message
    const { data: queueItem, error: queueError } = await supabase
      .from("message_queue")
      .select(
        `
        *,
        conversations (
          id,
          user_profiles!conversations_user_id_fkey (
            id,
            display_name,
            age,
            gender,
            bio,
            city,
            country,
            state,
            height,
            body_type,
            eye_color,
            hair_color,
            marital_status,
            profile_img,
            interests
          ),
          fictional_profiles (
            id,
            display_name,
            name,
            age,
            bio,
            about,
            city,
            country,
            state,
            height,
            hair_color,
            eye_color,
            relationship,
            image_url,
            interests
          )
        )
      `,
      )
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .maybeSingle();

    if (queueError) {
      return res.status(500).json({ error: queueError.message });
    }

    if (queueItem) {
      const userProfile = queueItem.conversations?.user_profiles;

      let userCredits = null;

      if (userProfile?.id) {
        const profileId = userProfile.id;

        console.log("====================================");
        console.log("💳 CREDIT LOOKUP");
        console.log("Profile ID:", profileId);
        console.log("====================================");

        const { data: creditRow, error: creditError } = await serviceSupabase
          .from("credits")
          .select("user_id, balance, created_at")
          .eq("user_id", profileId)
          .limit(1)
          .maybeSingle();

        console.log("💳 CREDIT LOOKUP RESULT:", {
          profileId,
          creditRow,
          creditError,
        });

        if (creditError) {
          console.error("❌ CREDIT QUERY ERROR:", creditError);
        } else if (!creditRow) {
          console.warn("⚠️ NO CREDIT ROW FOUND FOR PROFILE:", profileId);
        } else {
          console.log("✅ CREDIT FOUND:", creditRow);

          userCredits = creditRow;
        }
      }

      // Refresh ownership for current active queue
      await supabase
        .from("conversations")
        .update({
          active_operator_id: operator_id,
          active_operator_device: req.query.device_id,
          active_operator_at: new Date().toISOString(),
        })
        .eq("id", queueItem.conversation_id);

      // Get the actual message content
      const { data: message, error: msgError } = await supabase
        .from("messages")
        .select("*")
        .eq("id", queueItem.message_id)
        .single();

      if (msgError) {
        return res.status(500).json({ error: msgError.message });
      }

      const operatorMessage = maskMessageForOperator(message);

      await supabase
        .from("conversations")
        .update({
          active_operator_id: operator_id,
          active_operator_device: device_id,
          active_operator_at: new Date().toISOString(),
        })
        .eq("id", queueItem.conversation_id);

      return res.json({
        hasMessage: true,
        queueId: queueItem.id,
        conversationId: queueItem.conversation_id,
        message: operatorMessage,
        userProfile: queueItem.conversations.user_profiles,
        fictionalProfile: queueItem.conversations.fictional_profiles,
        expiresAt: queueItem.expires_at,
        // ✅ NEW: Add user credits to response
        userCredits: userCredits,
      });
    }

    return res.json({ hasMessage: false });
  } catch (err) {
    console.error("Current message error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/operator/assign-next", async (req, res) => {
  try {
    const { operator_id, device_id } = req.body;

    console.log("REQ BODY:", req.body);
    console.log("ASSIGN NEXT DEVICE:", device_id);

    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    // Get operator type and check if active
    const { data: operator, error: opError } = await supabase
      .from("operator_accounts")
      .select("operator_type, is_active")
      .eq("id", operator_id)
      .single();

    if (opError || !operator) {
      return res.status(404).json({ error: "Operator not found" });
    }

    if (!operator.is_active) {
      return res.status(403).json({ error: "Account deactivated" });
    }

    const pausedAssign = await pausedReply(operator.operator_type, {
      assigned: false,
      hasConversation: false,
    });
    if (pausedAssign) return res.json(pausedAssign);

    // ============================================
    // REGULAR OPERATOR - Get from message_queue
    // ============================================
    if (operator.operator_type === "regular") {
      // ✅ Clean up expired assignments (any operator)
      await supabase
        .from("message_queue")
        .update({
          status: "pending",
          assigned_operator_id: null,
          assigned_at: null,
          expires_at: null,
          conversation_assigned: false,
        })
        .eq("status", "assigned")
        .lt("expires_at", new Date().toISOString());

      // ✅ Also clean up orphaned records (assigned but no operator)
      await supabase
        .from("message_queue")
        .update({
          status: "pending",
          assigned_operator_id: null,
          assigned_at: null,
          expires_at: null,
          conversation_assigned: false,
        })
        .eq("status", "assigned")
        .is("assigned_operator_id", null);

      // Check if operator already has an assigned message
      const { data: existingAssigned } = await supabase
        .from("message_queue")
        .select("*")
        .eq("assigned_operator_id", operator_id)
        .eq("status", "assigned")
        .gte("expires_at", new Date().toISOString())
        .maybeSingle();

      if (existingAssigned) {
        // Get conversation details
        const { data: conversation } = await supabase
          .from("conversations")
          .select(
            `
            *,
            user_profiles!conversations_user_id_fkey (*),
            fictional_profiles!conversations_fictional_profile_id_fkey (*)
          `,
          )
          .eq("id", existingAssigned.conversation_id)
          .single();

        // ✅ NEW: Fetch user credits
        let userCredits = null;

        if (conversation?.user_profiles?.id) {
          console.log(
            "💳 ASSIGN-NEXT existing conversation - fetching credits:",
            conversation.user_profiles.id,
          );

          const { data: credits, error: creditsError } = await serviceSupabase
            .from("credits")
            .select("user_id, balance, created_at")
            .eq("user_id", conversation.user_profiles.id)
            .maybeSingle();

          console.log("💳 ASSIGN-NEXT EXISTING CREDIT RESULT:", {
            profileId: conversation.user_profiles.id,
            credits,
            error: creditsError,
          });

          if (creditsError) {
            console.error("❌ Failed to fetch user credits:", creditsError);
          } else {
            userCredits = credits;
          }
        }

        // Get all unread messages for this conversation
        const { data: messages, error: messagesError } = await supabase
          .from("messages")
          .select("*")
          // .eq("conversation_id", selectedMessage.conversation_id)
          .eq("conversation_id", existingAssigned.conversation_id)
          .eq("is_read", false)
          .eq("sender_type", "real_user")
          .order("created_at", { ascending: true });

        if (messagesError) {
          console.error("❌ Failed to fetch messages:", messagesError);
        }

        const operatorMessages = maskMessagesForOperator(messages || []);

        return res.json({
          assigned: true,
          type: "regular",
          queueId: existingAssigned.id,
          conversationId: conversation.id,
          allMessages: operatorMessages,
          userProfile: conversation.user_profiles,
          fictionalProfile: conversation.fictional_profiles,
          expiresAt: existingAssigned.expires_at,
          // ✅ NEW: Add user credits to response
          userCredits: userCredits,
        });
      }

      // Get all conversation IDs that are currently assigned (to exclude them)
      const { data: assignedConversations } = await supabase
        .from("message_queue")
        .select("conversation_id")
        .eq("status", "assigned")
        .gte("expires_at", new Date().toISOString());

      const assignedConvIds =
        assignedConversations?.map((c) => c.conversation_id) || [];

      // Build query for pending messages
      let query = supabase
        .from("message_queue")
        .select(
          `
          *,
          conversations!inner (
            id,
            user_profiles!conversations_user_id_fkey (*),
            fictional_profiles!conversations_fictional_profile_id_fkey (*)
          )
        `,
        )
        .eq("status", "pending")
        .eq("conversation_assigned", false)
        .order("created_at", { ascending: true })
        .limit(5); // Get a few to check

      // Exclude assigned conversations if any
      if (assignedConvIds.length > 0) {
        const idsString = assignedConvIds.map((id) => `${id}`).join(",");
        query = query.filter("conversation_id", "not.in", `(${idsString})`);
      }

      const { data: pendingMessages, error: pendingError } = await query;

      if (pendingError) {
        console.error("Pending error:", pendingError);
        return res.status(500).json({ error: pendingError.message });
      }

      if (!pendingMessages || pendingMessages.length === 0) {
        return res.json({ assigned: false, message: "No messages available" });
      }

      // Find first pending message whose conversation is not already assigned
      let selectedMessage = null;
      for (const msg of pendingMessages) {
        const { data: isAssigned } = await supabase
          .from("message_queue")
          .select("id")
          .eq("conversation_id", msg.conversation_id)
          .eq("status", "assigned")
          .gte("expires_at", new Date().toISOString())
          .maybeSingle();

        if (!isAssigned) {
          selectedMessage = msg;
          break;
        }
      }

      if (!selectedMessage) {
        return res.json({
          assigned: false,
          message: "No available conversations",
        });
      }

      const expiresAt = new Date();
      expiresAt.setMinutes(expiresAt.getMinutes() + 5);

      // Assign this message to the operator (only if it is still waiting)
      const { data: claimedRows, error: updateError } = await supabase
        .from("message_queue")
        .update({
          status: "assigned",
          assigned_operator_id: operator_id,
          assigned_at: new Date().toISOString(),
          expires_at: expiresAt.toISOString(),
          conversation_assigned: true,
        })
        .eq("id", selectedMessage.id)
        .eq("status", "pending")
        .select();

      if (updateError) throw updateError;
      const updated = claimedRows?.[0];
      if (!updated) {
        // Another operator took it a moment ago; the waiting room asks again
        return res.json({ assigned: false, message: "No messages available" });
      }

      // Save active operator/device ownership
      const { data: conversationUpdate, error: conversationUpdateError } =
        await supabase
          .from("conversations")
          .update({
            active_operator_id: operator_id,
            active_operator_device: device_id || null,
            active_operator_at: new Date().toISOString(),
          })
          .eq("id", selectedMessage.conversation_id)
          .select();

      console.log(
        "Conversation ownership update:",
        conversationUpdate,
        conversationUpdateError,
      );

      // Mark any other pending messages from the SAME conversation as conversation_assigned
      await supabase
        .from("message_queue")
        .update({ conversation_assigned: true })
        .eq("conversation_id", selectedMessage.conversation_id)
        .eq("status", "pending");

      // Get all unread messages for this conversation
      const { data: messages, error: messagesError } = await supabase
        .from("messages")
        .select("*")
        .eq("conversation_id", selectedMessage.conversation_id)
        .eq("is_read", false)
        .eq("sender_type", "real_user")
        .order("created_at", { ascending: true });

      if (messagesError) {
        console.error("❌ Failed to fetch messages:", messagesError);
      }
      const userProfile = selectedMessage.conversations?.user_profiles;

      let userCredits = null;

      if (userProfile?.id) {
        console.log(
          "💳 ASSIGN-NEXT new conversation - fetching credits:",
          userProfile.id,
        );

        const { data: credits, error: creditsError } = await serviceSupabase
          .from("credits")
          .select("user_id, balance, created_at")
          .eq("user_id", userProfile.id)
          .maybeSingle();

        console.log("💳 ASSIGN-NEXT NEW CREDIT RESULT:", {
          profileId: userProfile.id,
          credits,
          error: creditsError,
        });

        if (creditsError) {
          console.error("❌ Failed to fetch user credits:", creditsError);
        } else {
          userCredits = credits;
        }
      }

      const operatorMessages = maskMessagesForOperator(messages || []);

      return res.json({
        assigned: true,
        type: "regular",
        queueId: updated.id,
        conversationId: selectedMessage.conversation_id,
        allMessages: operatorMessages,
        userProfile: selectedMessage.conversations.user_profiles,
        fictionalProfile: selectedMessage.conversations.fictional_profiles,
        expiresAt: expiresAt.toISOString(),
        userCredits: userCredits, // ✅ Include user credits in the response
      });
    }

    // POKE OPERATOR - unchanged
    else if (operator.operator_type === "poke") {
      const { data: pendingUser, error: pendingError } = await supabase
        .from("poke_queue")
        .select("*")
        .eq("status", "pending")
        .order("created_at", { ascending: true })
        .limit(1)
        .maybeSingle();

      if (pendingError) throw pendingError;

      if (!pendingUser) {
        return res.json({ assigned: false, message: "No new users available" });
      }

      const expiresAt = new Date();
      expiresAt.setMinutes(expiresAt.getMinutes() + 10); // pokers get 10 minutes

      const { data: pokeRows, error: updateError } = await supabase
        .from("poke_queue")
        .update({
          status: "assigned",
          assigned_poker_id: operator_id,
          assigned_at: new Date().toISOString(),
          expires_at: expiresAt.toISOString(),
        })
        .eq("id", pendingUser.id)
        .eq("status", "pending")
        .select();

      if (updateError) throw updateError;
      const updated = pokeRows?.[0];
      if (!updated) {
        return res.json({ assigned: false, message: "No new users available" });
      }

      const { data: userProfile } = await supabase
        .from("user_profiles")
        .select("*")
        .eq("id", pendingUser.user_profile_id)
        .single();

      const { data: fictionalProfile } = await supabase
        .from("fictional_profiles")
        .select("*")
        .eq("country", userProfile?.country)
        .limit(1)
        .maybeSingle();

      return res.json({
        assigned: true,
        type: "poke",
        queueId: updated.id,
        userProfile: userProfile,
        fictionalProfile: fictionalProfile,
        expiresAt: expiresAt.toISOString(),
      });
    }

    // STOPPED OPERATOR - unchanged
    else if (operator.operator_type === "stopped") {
      const { data: pendingConv, error: pendingError } = await supabase
        .from("stopped_queue")
        .select("*")
        .eq("status", "pending")
        .order("created_at", { ascending: true })
        .limit(1)
        .maybeSingle();

      if (pendingError) throw pendingError;

      if (!pendingConv) {
        return res.json({
          assigned: false,
          message: "No stopped conversations available",
        });
      }

      const expiresAt = new Date();
      expiresAt.setMinutes(expiresAt.getMinutes() + 5);

      // Atomic assignment
      const { data: updated, error: updateError } = await supabase
        .from("stopped_queue")
        .update({
          status: "assigned",
          assigned_operator_id: operator_id,
          assigned_at: new Date().toISOString(),
          expires_at: expiresAt.toISOString(),
        })
        .eq("id", pendingConv.id)
        .eq("status", "pending")
        .select()
        .single();

      if (!updated) {
        return res.json({
          assigned: false,
          message: "Conversation already assigned",
        });
      }

      if (updateError) throw updateError;

      const { data: conversation } = await supabase
        .from("conversations")
        .select(
          `
      *,
      user_profiles!conversations_user_id_fkey (*),
      fictional_profiles!conversations_fictional_profile_id_fkey (*)
    `,
        )
        .eq("id", pendingConv.conversation_id)
        .single();

      return res.json({
        assigned: true,
        type: "stopped",
        queueId: updated.id,
        conversationId: conversation.id,
        userProfile: conversation.user_profiles,
        fictionalProfile: conversation.fictional_profiles,
        expiresAt: expiresAt.toISOString(),
      });
    }
  } catch (err) {
    console.error("Assign next error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// QUEUE HOLDS
// ==========================
// A send only goes out if the operator still holds the work. Holds are
// closed in one database step, so a second tab, device or double click
// can never send the same reply twice.

const HOLD_LOST = {
  error: "Your time on this message ran out, so it went back to the queue.",
  hold_lost: true,
};

async function liveRegularHold(queueId, conversationId, operatorId) {
  const { data } = await supabase
    .from("message_queue")
    .select("id, conversation_id, assigned_at, expires_at")
    .eq("id", queueId)
    .eq("conversation_id", conversationId)
    .eq("assigned_operator_id", operatorId)
    .eq("status", "assigned")
    .gte("expires_at", new Date().toISOString())
    .maybeSingle();
  return data || null;
}

async function profilePhotoByUrl(fictionalProfileId, imageUrl) {
  if (!fictionalProfileId || !imageUrl) return null;
  const { data } = await supabase
    .from("fictional_private_photos")
    .select("id, image_url")
    .eq("fictional_profile_id", fictionalProfileId)
    .eq("image_url", imageUrl)
    .limit(1);
  return data?.[0] || null;
}

// May this operator send into this conversation right now? Either they
// hold it (regular or stopped work), or they sent a message in it in the
// last few minutes (photos after a reply, outreach or poke message).
const RECENT_SEND_MS = 5 * 60 * 1000;
async function canSendInto(conversationId, operatorId) {
  const now = new Date().toISOString();
  const [regular, stopped, recent] = await Promise.all([
    supabase
      .from("message_queue")
      .select("id")
      .eq("conversation_id", conversationId)
      .eq("assigned_operator_id", operatorId)
      .eq("status", "assigned")
      .gte("expires_at", now)
      .limit(1),
    supabase
      .from("stopped_queue")
      .select("id")
      .eq("conversation_id", conversationId)
      .eq("assigned_operator_id", operatorId)
      .eq("status", "assigned")
      .gte("expires_at", now)
      .limit(1),
    supabase
      .from("messages")
      .select("id")
      .eq("conversation_id", conversationId)
      .eq("operator_id", operatorId)
      .gte("created_at", new Date(Date.now() - RECENT_SEND_MS).toISOString())
      .limit(1),
  ]);
  return !!(regular.data?.length || stopped.data?.length || recent.data?.length);
}

// Is this chat still the operator's to answer? The chat screen asks when it
// opens, so a finished chat can't be reopened with the browser's Back
// button (or a second tab) and answered again.
app.get("/operator/hold-status", async (req, res) => {
  try {
    const queueId = String(req.query.queue_id || "");
    if (!queueId) return res.status(400).json({ error: "Missing queue_id" });
    const operatorId = req.operator.id;
    const now = new Date().toISOString();
    const [regular, stopped] = await Promise.all([
      supabase
        .from("message_queue")
        .select("id, expires_at")
        .eq("id", queueId)
        .eq("assigned_operator_id", operatorId)
        .eq("status", "assigned")
        .gte("expires_at", now)
        .limit(1),
      supabase
        .from("stopped_queue")
        .select("id, expires_at")
        .eq("id", queueId)
        .eq("assigned_operator_id", operatorId)
        .eq("status", "assigned")
        .gte("expires_at", now)
        .limit(1),
    ]);
    if (regular.error) throw regular.error;
    if (stopped.error) throw stopped.error;
    const row = regular.data?.[0] || stopped.data?.[0] || null;
    res.json({ live: !!row, expires_at: row?.expires_at || null });
  } catch (err) {
    console.error("Hold status error:", err.message);
    res.status(500).json({ error: "Could not check this chat." });
  }
});

app.post("/operator/send-reply", async (req, res) => {
  try {
    const { queue_id, conversation_id, device_id } = req.body;
    const operator_id = req.operator.id;
    const content = typeof req.body.content === "string" ? req.body.content : "";

    // Drop any attached photo while photo sending is paused
    const image_url = PRIVATE_PHOTOS_ENABLED ? req.body.image_url || null : null;

    if (!queue_id || !conversation_id) {
      return res.status(400).json({ error: "Missing required fields" });
    }
    if (!content && !image_url) {
      return res.status(400).json({ error: "Either content or image is required" });
    }
    if (content && content.length < 20) {
      return res.status(400).json({ error: "Message must be at least 20 characters" });
    }

    // 1. The operator must still hold this message (not expired, not
    //    taken back by the queue and given to someone else)
    const hold = await liveRegularHold(queue_id, conversation_id, operator_id);
    if (!hold) return res.status(409).json(HOLD_LOST);

    // 2. Sender and member come from the conversation, never the request
    const { data: conversation, error: conversationError } = await supabase
      .from("conversations")
      .select("id, fictional_profile_id, active_operator_id, active_operator_device")
      .eq("id", conversation_id)
      .single();
    if (conversationError || !conversation) {
      return res.status(404).json({ error: "Conversation not found." });
    }
    const fictional_profile_id = conversation.fictional_profile_id;

    // 3. Same account open on another device/tab that took the hold over
    if (
      conversation.active_operator_id === operator_id &&
      conversation.active_operator_device &&
      device_id &&
      conversation.active_operator_device !== device_id
    ) {
      return res.status(409).json({
        error:
          "This conversation is already active on another device/tab for this operator account.",
        duplicate_device: true,
      });
    }

    // 4. A photo must be one of this profile's private photos
    let photo = null;
    if (image_url) {
      photo = await profilePhotoByUrl(fictional_profile_id, image_url);
      if (!photo) {
        return res.status(400).json({ error: "That photo does not belong to this profile." });
      }
    }

    // 5. Contact-detail check
    if (content) {
      const { canSend } = await validateOperatorMessage(supabase, content, operator_id);
      if (!canSend) {
        console.log(`OPERATOR VIOLATION: Operator ${operator_id} blocked`);
        await supabase
          .from("message_queue")
          .update({
            status: "pending",
            assigned_operator_id: null,
            assigned_at: null,
            expires_at: null,
            conversation_assigned: false,
          })
          .eq("id", queue_id)
          .eq("status", "assigned");
        await supabase
          .from("conversations")
          .update({ active_operator_id: null, active_operator_device: null, active_operator_at: null })
          .eq("id", conversation_id);
        await supabase
          .from("operator_sessions")
          .update({ status: "offline" })
          .eq("operator_id", operator_id);
        return res.status(403).json({
          error: "Message blocked - contact information detected. Your account has been flagged.",
          logout: true,
          message_blocked: true,
        });
      }
    }

    // 6. Claim: close the hold in one step. Only one request (tab, device
    //    or double click) can win this; the others get "time ran out".
    const claimedAt = new Date().toISOString();
    const { data: claimed, error: claimErr } = await supabase
      .from("message_queue")
      .update({ status: "completed", conversation_assigned: false })
      .eq("id", queue_id)
      .eq("conversation_id", conversation_id)
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .select("id");
    if (claimErr) throw claimErr;
    if (!claimed?.length) return res.status(409).json(HOLD_LOST);

    // 7. Send
    const { data: message, error: insertError } = await supabase
      .from("messages")
      .insert({
        conversation_id,
        sender_type: "fictional",
        sender_fictional_id: fictional_profile_id,
        content: content || null,
        image_url: photo ? photo.image_url : null,
        direction: "fictional_to_user",
        credit_cost: 0,
        operator_id,
      })
      .select()
      .single();

    if (insertError) {
      // Give the hold back so the operator can try again
      await supabase
        .from("message_queue")
        .update({ status: "assigned", conversation_assigned: true })
        .eq("id", queue_id)
        .eq("status", "completed");
      console.error("Insert error:", insertError);
      return res.status(500).json({ error: "Could not send the message. Please try again." });
    }

    if (photo) {
      await supabase.from("photo_sent_log").insert({
        photo_id: photo.id,
        conversation_id,
        sent_by_operator_id: operator_id,
        message_id: message.id,
        sent_at: new Date().toISOString(),
      });
    }

    // 8. Tidy up
    await supabase
      .from("conversations")
      .update({
        last_message_at: message.created_at,
        last_message_sender_id: fictional_profile_id,
        last_message_preview: content ? content.substring(0, 50) : "📷 Sent a photo",
        active_operator_id: null,
        active_operator_device: null,
        active_operator_at: null,
      })
      .eq("id", conversation_id);

    // Everything the member sent up to the reply was part of this hold (the
    // chat shows new messages while the operator types), so one reply
    // answers them all. Anything sent after the reply starts a new queue
    // entry (database trigger) and stays unread for the next operator.
    await supabase
      .from("messages")
      .update({ is_read: true })
      .eq("conversation_id", conversation_id)
      .eq("sender_type", "real_user")
      .eq("is_read", false)
      .lte("created_at", claimedAt);

    // Queue entries for the messages just answered (flagged when the hold
    // started) are done too, so they don't sit in the queue forever
    await supabase
      .from("message_queue")
      .update({ status: "completed", conversation_assigned: false })
      .eq("conversation_id", conversation_id)
      .eq("status", "pending")
      .eq("conversation_assigned", true);

    res.json({ success: true, message });
  } catch (err) {
    console.error("Send reply error:", err);
    res.status(500).json({ error: "Could not send the message. Please try again." });
  }
});

// Release a message back to the queue (when operator stops chatting or logs out)
// Release a message back to the queue (when operator stops chatting or logs out)
app.post("/operator/release-message", async (req, res) => {
  try {
    const { queue_id } = req.body;
    const operator_id = req.operator.id;

    if (!queue_id) {
      return res.status(400).json({ error: "Missing queue_id" });
    }

    console.log(`🔄 Releasing message ${queue_id} back to queue`);

    let released = false;
    let conversationId = null;

    // Try regular queue
    const { data: regularRows, error: regularError } = await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false,
      })
      .eq("id", queue_id)
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .select();

    if (regularError) throw regularError;

    if (regularRows?.length) {
      released = true;
      conversationId = regularRows[0].conversation_id;
      console.log(`✅ Released regular queue item ${queue_id}`);
    }

    // Try stopped queue
    if (!released) {
      const { data: stoppedRows, error: stoppedError } = await supabase
        .from("stopped_queue")
        .update({
          status: "pending",
          assigned_operator_id: null,
          assigned_at: null,
          expires_at: null,
        })
        .eq("id", queue_id)
        .eq("assigned_operator_id", operator_id)
        .eq("status", "assigned")
        .select();

      if (stoppedError) throw stoppedError;

      if (stoppedRows?.length) {
        released = true;
        conversationId = stoppedRows[0].conversation_id;
        console.log(`✅ Released stopped queue item ${queue_id}`);
      }
    }

    // Try poke queue
    if (!released) {
      const { data: pokeRows, error: pokeError } = await supabase
        .from("poke_queue")
        .update({
          status: "pending",
          assigned_poker_id: null,
          assigned_at: null,
          expires_at: null,
        })
        .eq("id", queue_id)
        .eq("assigned_poker_id", operator_id)
        .eq("status", "assigned")
        .select();

      if (pokeError) throw pokeError;

      if (pokeRows?.length) {
        released = true;
        // Poke queue doesn't have conversation_id, but we can get it from the user
        console.log(`✅ Released poke queue item ${queue_id}`);
      }
    }

    // 🔥 CRITICAL FIX: Clear conversation ownership if we have a conversationId
    if (released && conversationId) {
      const { error: convError } = await supabase
        .from("conversations")
        .update({
          active_operator_id: null,
          active_operator_device: null,
          active_operator_at: null,
        })
        .eq("id", conversationId);

      if (convError) {
        console.error("❌ Failed to clear conversation ownership:", convError);
      } else {
        console.log(`✅ Cleared conversation ownership for ${conversationId}`);
      }
    }

    // Also clean up operator session if needed
    if (operator_id) {
      await supabase
        .from("operator_sessions")
        .update({
          last_heartbeat: new Date().toISOString(),
          current_message_id: null,
        })
        .eq("operator_id", operator_id);
    }

    if (!released) {
      console.log(`⚠️ Queue item ${queue_id} not found or already released`);
    }

    res.json({ success: true, message: "Message released back to queue" });
  } catch (err) {
    console.error("Release message error:", err);
    res.status(500).json({ error: err.message });
  }
});

// New endpoint: Force clear conversation lock (for recovery)
app.post("/operator/force-clear-lock", async (req, res) => {
  try {
    const { conversation_id, operator_id } = req.body;

    if (!conversation_id) {
      return res.status(400).json({ error: "Missing conversation_id" });
    }

    // Verify the operator has access to this conversation
    const { data: queueItem } = await supabase
      .from("message_queue")
      .select("id")
      .eq("conversation_id", conversation_id)
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .maybeSingle();

    if (!queueItem) {
      return res.status(403).json({ error: "Not authorized" });
    }

    // Release the queue item
    await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false,
      })
      .eq("id", queueItem.id);

    // Clear conversation ownership
    await supabase
      .from("conversations")
      .update({
        active_operator_id: null,
        active_operator_device: null,
        active_operator_at: null,
      })
      .eq("id", conversation_id);

    res.json({ success: true, message: "Lock cleared successfully" });
  } catch (err) {
    console.error("Force clear lock error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// OPERATOR REPORTS A MEMBER
// ==========================
// Saved as a flagged message (detection_type "operator_report") so it
// shows on the manager app's Security Alerts page for review. The member
// is taken from the conversation, and the operator from their token.
app.post("/operator/report-user", async (req, res) => {
  try {
    const { conversation_id } = req.body || {};
    const reason = String(req.body?.reason || "").trim().slice(0, 1000);

    if (!conversation_id) {
      return res.status(400).json({ error: "Missing conversation_id" });
    }
    if (reason.length < 5) {
      return res
        .status(400)
        .json({ error: "Please describe the problem (at least 5 characters)." });
    }

    const { data: conversation, error: convError } = await supabase
      .from("conversations")
      .select("id, user_id")
      .eq("id", conversation_id)
      .maybeSingle();

    if (convError) throw convError;
    if (!conversation) {
      return res.status(404).json({ error: "Conversation not found" });
    }

    const { error: insertError } = await supabase.from("flagged_messages").insert({
      conversation_id: conversation.id,
      user_id: conversation.user_id,
      original_content: reason,
      masked_content: `Reported by operator ${req.operator.username}`,
      detection_type: "operator_report",
      detected_at: new Date().toISOString(),
      reviewed: false,
    });

    if (insertError) throw insertError;

    return res.json({ success: true });
  } catch (err) {
    console.error("Operator report error:", err);
    return res.status(500).json({ error: "Could not send the report" });
  }
});

// ==========================
// OPERATOR REPORTS A FELLOW OPERATOR'S MESSAGE
// ==========================
// The reported operator and the message text are read from the database,
// never from the request, so nobody can be framed. Operators can't
// report their own messages, and each operator can report a message once.
app.post("/operator/report-message", async (req, res) => {
  try {
    const { message_id } = req.body || {};
    const reason = String(req.body?.reason || "").trim().slice(0, 1000);

    if (!message_id) {
      return res.status(400).json({ error: "Missing message_id" });
    }
    if (reason.length < 5) {
      return res
        .status(400)
        .json({ error: "Please describe the problem (at least 5 characters)." });
    }

    const { data: message, error: msgError } = await supabase
      .from("messages")
      .select("id, conversation_id, operator_id, content, image_url, sender_type")
      .eq("id", message_id)
      .maybeSingle();

    if (msgError) throw msgError;
    if (!message || message.sender_type === "real_user" || !message.operator_id) {
      return res
        .status(400)
        .json({ error: "Only messages sent by an operator can be reported." });
    }
    if (message.operator_id === req.operator.id) {
      return res.status(400).json({ error: "You can't report your own message." });
    }

    const { error: insertError } = await supabase.from("operator_reports").insert({
      reporter_operator_id: req.operator.id,
      reported_operator_id: message.operator_id,
      message_id: message.id,
      conversation_id: message.conversation_id,
      message_content:
        message.content || (message.image_url ? `[Photo] ${message.image_url}` : null),
      reason,
    });

    if (insertError) {
      if (insertError.code === "23505") {
        return res
          .status(409)
          .json({ error: "You've already reported this message." });
      }
      throw insertError;
    }

    return res.json({ success: true });
  } catch (err) {
    console.error("Report message error:", err);
    return res.status(500).json({ error: "Could not send the report" });
  }
});

// ==========================
// LOGBOOK & PRIVATE PHOTOS ENDPOINTS
// ==========================

// Get private photos for a fictional profile
app.get("/operator/private-photos/:fictionalId", async (req, res) => {
  try {
    const { fictionalId } = req.params;
    const { conversation_id } = req.query;

    // ✅ Show no photos to pick while photo sending is paused
    if (!PRIVATE_PHOTOS_ENABLED) {
      return res.json([]);
    }

    const { data: photos, error } = await supabase
      .from("fictional_private_photos")
      .select("*")
      .eq("fictional_profile_id", fictionalId)
      .order("display_order", { ascending: true });

    if (error) throw error;

    // Check which photos were already sent to this conversation
    let sentPhotos = [];
    if (conversation_id) {
      const { data, error: sentError } = await supabase
        .from("photo_sent_log")
        .select("photo_id")
        .eq("conversation_id", conversation_id);

      if (sentError) throw sentError;
      sentPhotos = data || [];
    }

    const sentPhotoIds = new Set(sentPhotos?.map((p) => p.photo_id) || []);

    const photosWithStatus = photos.map((photo) => ({
      ...photo,
      is_sent_to_conversation: sentPhotoIds.has(photo.id),
    }));

    res.json(photosWithStatus);
  } catch (err) {
    console.error("Private photos error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Send a private photo
app.post("/operator/send-photo", async (req, res) => {
  try {
    if (!PRIVATE_PHOTOS_ENABLED) {
      return res.status(403).json({ error: PHOTOS_PAUSED_MESSAGE });
    }

    const { photo_id, conversation_id } = req.body;
    const operator_id = req.operator.id;

    if (!photo_id || !conversation_id) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    // The sender is the conversation's profile, never the request's
    const { data: conv, error: convErr } = await supabase
      .from("conversations")
      .select("id, fictional_profile_id")
      .eq("id", conversation_id)
      .maybeSingle();
    if (convErr) throw convErr;
    if (!conv) return res.status(404).json({ error: "Conversation not found." });
    const fictional_profile_id = conv.fictional_profile_id;

    // Only an operator working this conversation right now may send
    if (!(await canSendInto(conversation_id, operator_id))) {
      return res.status(409).json(HOLD_LOST);
    }

    // Check if photo was already sent to this conversation
    const { data: existing, error: checkError } = await supabase
      .from("photo_sent_log")
      .select("id")
      .eq("photo_id", photo_id)
      .eq("conversation_id", conversation_id)
      .maybeSingle();

    if (checkError) throw checkError;

    if (existing) {
      return res.status(400).json({
        error: "This photo has already been sent in this conversation",
      });
    }

    // The photo must be one of this profile's private photos
    const { data: photo, error: photoError } = await supabase
      .from("fictional_private_photos")
      .select("image_url")
      .eq("id", photo_id)
      .eq("fictional_profile_id", fictional_profile_id)
      .maybeSingle();

    if (photoError) throw photoError;
    if (!photo) {
      return res.status(400).json({ error: "That photo does not belong to this profile." });
    }

    // Insert message with image
    const { data: message, error: insertError } = await supabase
      .from("messages")
      .insert({
        conversation_id: conversation_id,
        sender_type: "fictional",
        sender_fictional_id: fictional_profile_id,
        content: null,
        image_url: photo.image_url,
        direction: "fictional_to_user",
        credit_cost: 0,
        operator_id: operator_id,
      })
      .select()
      .single();

    if (insertError) throw insertError;

    // ✅ Log that the photo was sent with the message_id
    await supabase.from("photo_sent_log").insert({
      photo_id: photo_id,
      conversation_id: conversation_id,
      sent_by_operator_id: operator_id,
      message_id: message.id, // ✅ ADD THIS - links photo to the message
      sent_at: new Date().toISOString(),
    });

    // Update conversation last message
    await supabase
      .from("conversations")
      .update({
        last_message_at: message.created_at,
        last_message_sender_id: fictional_profile_id,
        last_message_preview: "📷 Sent a photo",
      })
      .eq("id", conversation_id);

    res.json({ success: true, message });
  } catch (err) {
    console.error("Send photo error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Get user logbook
app.get("/operator/user-logbook/:conversationId", async (req, res) => {
  try {
    const { conversationId } = req.params;

    const { data, error } = await supabase
      .from("user_logbook")
      .select("*")
      .eq("conversation_id", conversationId);

    if (error) throw error;

    const logbookMap = {};

    data?.forEach((item) => {
      logbookMap[item.category] = {
        value: item.value,
        created_at: item.created_at,
        updated_at: item.updated_at,
        operator_id: item.operator_id,
      };
    });

    res.json(logbookMap);
  } catch (err) {
    console.error("User logbook error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Save user logbook entry
app.post("/operator/user-logbook", async (req, res) => {
  try {
    const { conversation_id, user_profile_id, category, value, operator_id } =
      req.body;

    if (!conversation_id || !category || !operator_id) {
      return res.status(400).json({
        error: "Missing required fields",
      });
    }

    const { data, error } = await supabase
      .from("user_logbook")
      .upsert(
        {
          conversation_id,
          user_profile_id,
          category,
          value: value || null,
          operator_id,
          updated_at: new Date().toISOString(),
        },
        {
          onConflict: "conversation_id,category",
        },
      )
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, data });
  } catch (err) {
    console.error("Save user logbook error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Get fictional logbook
app.get("/operator/fictional-logbook/:conversationId", async (req, res) => {
  try {
    const { conversationId } = req.params;

    const { data, error } = await supabase
      .from("fictional_logbook")
      .select("*")
      .eq("conversation_id", conversationId);

    if (error) throw error;

    const logbookMap = {};

    data?.forEach((item) => {
      logbookMap[item.category] = {
        value: item.value,
        created_at: item.created_at,
        updated_at: item.updated_at,
        operator_id: item.operator_id,
      };
    });

    res.json(logbookMap);
  } catch (err) {
    console.error("Fictional logbook error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Save fictional logbook entry
app.post("/operator/fictional-logbook", async (req, res) => {
  try {
    const {
      conversation_id,
      fictional_profile_id,
      category,
      value,
      operator_id,
    } = req.body;

    if (!conversation_id || !category || !operator_id) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    const { data, error } = await supabase
      .from("fictional_logbook")
      .upsert(
        {
          conversation_id,
          fictional_profile_id,
          category,
          value: value || null,
          operator_id,
          updated_at: new Date().toISOString(),
        },
        {
          onConflict: "conversation_id,category",
        },
      )
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, data });
  } catch (err) {
    console.error("Save fictional logbook error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/operator/heartbeat", async (req, res) => {
  try {
    const { operator_id } = req.body;

    if (!operator_id) {
      return res.status(400).json({
        error: "operator_id required",
      });
    }

    await supabase
      .from("operator_accounts")
      .update({
        last_seen_at: new Date().toISOString(),
      })
      .eq("id", operator_id);

    res.json({
      success: true,
    });
  } catch (err) {
    console.error("Heartbeat error:", err);

    res.status(500).json({
      error: err.message,
    });
  }
});

// ***********************************************
// ==========================
// SMART FICTIONAL PROFILE SELECTOR FOR POKERS
// ==========================
// ============================================================
// SMART FICTIONAL PROFILE MATCHING FOR POKER
// Priority:
// 1. Same city + same state
// 2. Same state
// 3. Same country
// 4. Interests
// 5. Age
// 6. Profile completeness
// 7. Small random factor
// ============================================================

// ============================================================
// POKER MATCHING
// New sign-ups: the poker messages from the fictional profile
// closest to the user (same city, else nearest by real distance).
// Likes: the poker messages from the profile the user liked.
// ============================================================
const normText = (v) => String(v ?? "").trim().toLowerCase();

const normGender = (v) => {
  const g = normText(v);
  if (["female", "woman", "women", "f", "girl"].includes(g)) return "female";
  if (["male", "man", "men", "m", "boy"].includes(g)) return "male";
  return null;
};

const toNumber = (v) => {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
};

// Great-circle distance in km
function distanceKm(a, b) {
  const R = 6371;
  const rad = (d) => (d * Math.PI) / 180;
  const dLat = rad(b.lat - a.lat);
  const dLng = rad(b.lng - a.lng);
  const h =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(rad(a.lat)) * Math.cos(rad(b.lat)) * Math.sin(dLng / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(h));
}

async function fetchAllRows(table, columns) {
  const rows = [];
  const size = 1000;
  for (let from = 0; ; from += size) {
    const { data, error } = await supabase
      .from(table)
      .select(columns)
      .range(from, from + size - 1);
    if (error) throw error;
    rows.push(...(data || []));
    if (!data || data.length < size) break;
  }
  return rows;
}

// Cities (with coordinates) and neighbouring states, cached for 10 minutes
let pokerGeoCache = { loadedAt: 0, cities: new Map(), neighbors: new Map() };

async function loadPokerGeo() {
  if (Date.now() - pokerGeoCache.loadedAt < 10 * 60 * 1000) return pokerGeoCache;

  const cities = new Map(); // city name -> [{ state, lat, lng }]
  const neighbors = new Map(); // state name -> Set(neighbour state names)

  try {
    const stateNameById = new Map();
    for (const s of await fetchAllRows("states", "id, state_name")) {
      stateNameById.set(s.id, normText(s.state_name));
    }

    for (const c of await fetchAllRows(
      "cities",
      "city_name, state_id, latitude, longitude",
    )) {
      const lat = toNumber(c.latitude);
      const lng = toNumber(c.longitude);
      if (lat === null || lng === null) continue;
      const key = normText(c.city_name);
      if (!cities.has(key)) cities.set(key, []);
      cities.get(key).push({ state: stateNameById.get(c.state_id) || "", lat, lng });
    }

    for (const r of await fetchAllRows(
      "state_neighbors",
      "state_id, neighbor_state_id",
    )) {
      const a = stateNameById.get(r.state_id);
      const b = stateNameById.get(r.neighbor_state_id);
      if (!a || !b) continue;
      for (const [x, y] of [
        [a, b],
        [b, a],
      ]) {
        if (!neighbors.has(x)) neighbors.set(x, new Set());
        neighbors.get(x).add(y);
      }
    }
  } catch (err) {
    console.error("Poker geo data load failed:", err.message);
  }

  pokerGeoCache = { loadedAt: Date.now(), cities, neighbors };
  return pokerGeoCache;
}

// Coordinates from the profile itself, else from its city in the cities table
function coordsFor(entity, geo) {
  const lat = toNumber(entity.location_latitude);
  const lng = toNumber(entity.location_longitude);
  if (lat !== null && lng !== null && !(lat === 0 && lng === 0)) {
    return { lat, lng };
  }
  const options = geo.cities.get(normText(entity.city));
  if (!options?.length) return null;
  const state = normText(entity.state);
  const hit =
    (state && options.find((o) => o.state === state)) ||
    (options.length === 1 ? options[0] : null);
  return hit ? { lat: hit.lat, lng: hit.lng } : null;
}

async function getSuggestedFictionalProfiles(user) {
  try {
    // Fresh details from the user's profile (the queue copy can be
    // incomplete, e.g. it often has no state).
    let profile = null;
    if (user.user_profile_id) {
      const { data } = await supabase
        .from("user_profiles")
        .select("*")
        .eq("id", user.user_profile_id)
        .maybeSingle();
      profile = data || null;
    }

    const me = {
      city: profile?.city ?? user.user_city,
      state: profile?.state ?? user.user_state,
      country: profile?.country ?? user.user_country,
      age: toNumber(profile?.age ?? user.user_age),
      interests: (Array.isArray(profile?.interests)
        ? profile.interests
        : Array.isArray(user.user_interests)
          ? user.user_interests
          : []
      ).map(normText),
      lookingFor: normGender(profile?.looking_gender),
      location_latitude: profile?.location_latitude,
      location_longitude: profile?.location_longitude,
    };

    const geo = await loadPokerGeo();
    const myCoords = coordsFor(me, geo);
    const myCity = normText(me.city);
    const myState = normText(me.state);

    // Active fictional profiles in the user's country
    let query = supabase
      .from("fictional_profiles")
      .select("*")
      .eq("is_deleted", false);
    if (me.country) query = query.ilike("country", String(me.country).trim());

    const { data, error } = await query;
    if (error) throw error;
    let candidates = data || [];

    // Never suggest a profile the user blocked or already chats with
    if (user.user_profile_id && candidates.length) {
      const [blocks, convs] = await Promise.all([
        supabase
          .from("blocked_profiles")
          .select("blocked_fictional_id")
          .eq("user_profile_id", user.user_profile_id),
        supabase
          .from("conversations")
          .select("fictional_profile_id")
          .eq("user_id", user.user_profile_id),
      ]);
      const exclude = new Set([
        ...(blocks.data || []).map((b) => b.blocked_fictional_id),
        ...(convs.data || []).map((c) => c.fictional_profile_id),
      ]);
      candidates = candidates.filter((p) => !exclude.has(p.id));
    }

    // Respect who the user is looking for (never empties the list)
    if (me.lookingFor) {
      const matching = candidates.filter((p) => {
        const g = normGender(p.gender);
        return !g || g === me.lookingFor;
      });
      if (matching.length) candidates = matching;
    }

    const neighborStates = geo.neighbors.get(myState) || new Set();

    const scored = candidates.map((p) => {
      const pCity = normText(p.city);
      const pState = normText(p.state);
      const sameState = !!(myState && pState && myState === pState);
      const sameCity = !!(
        myCity &&
        pCity &&
        myCity === pCity &&
        (!myState || !pState || sameState)
      );

      const pCoords = coordsFor(p, geo);
      const km = myCoords && pCoords ? distanceKm(myCoords, pCoords) : null;

      // Distance decides the order. Without coordinates, estimate it
      // from the region so a nearby state still beats a far one.
      let effectiveKm;
      let label;
      if (sameCity) {
        effectiveKm = 0;
        label = "Same city";
      } else if (km !== null) {
        effectiveKm = km;
        label = `${Math.round(km)} km away`;
      } else if (sameState) {
        effectiveKm = 150;
        label = "Same state";
      } else if (pState && neighborStates.has(pState)) {
        effectiveKm = 400;
        label = "Neighbouring state";
      } else {
        effectiveKm = 1500;
        label = "Same country";
      }

      // Age and interests only break ties between equally close profiles
      const reasons = [label];
      let bonus = 0;
      const pAge = toNumber(p.age);
      if (me.age && pAge) {
        const diff = Math.abs(pAge - me.age);
        if (diff <= 2) {
          bonus += 3;
          reasons.push("Very similar age");
        } else if (diff <= 5) {
          bonus += 2;
          reasons.push("Similar age");
        } else if (diff <= 10) {
          bonus += 1;
        }
      }
      if (me.interests.length && Array.isArray(p.interests)) {
        const pInterests = p.interests.map(normText);
        const shared = me.interests.filter((i) => pInterests.includes(i)).length;
        if (shared) {
          bonus += Math.min(shared, 3);
          reasons.push(`${shared} shared interest${shared > 1 ? "s" : ""}`);
        }
      }
      if (p.image_url) bonus += 0.5;
      bonus += Math.random(); // vary the order among equally good matches

      return {
        ...p,
        distanceKm: km === null ? null : Math.round(km),
        distanceLabel: label,
        matchReasons: reasons,
        _band: effectiveKm === 0 ? 0 : Math.ceil(effectiveKm / 5), // 5 km bands
        _bonus: bonus,
      };
    });

    scored.sort((a, b) => a._band - b._band || b._bonus - a._bonus);

    return scored.slice(0, 10).map(({ _band, _bonus, ...rest }) => rest);
  } catch (err) {
    console.error("❌ Error getting Poker fictional profile suggestions:", err);
    return [];
  }
}

// ============================================================
// POKER PROFILE SELECTOR
// ============================================================
async function selectBestFictionalProfile(user) {
  try {
    const suggestions = await getSuggestedFictionalProfiles(user);

    // Likes: message the user from the profile they liked
    // (most recent like first)
    const likedIds = Array.isArray(user.liked_fictional_ids)
      ? user.liked_fictional_ids.filter(Boolean)
      : [];

    if (likedIds.length) {
      const { data: liked, error } = await supabase
        .from("fictional_profiles")
        .select("*")
        .in("id", likedIds)
        .eq("is_deleted", false);

      if (error) {
        console.error("❌ Error fetching liked fictional profiles:", error);
      } else if (liked?.length) {
        const order = (id) => likedIds.lastIndexOf(id);
        const likedProfiles = liked
          .sort((a, b) => order(b.id) - order(a.id))
          .map((p) => ({
            ...p,
            isLiked: true,
            distanceLabel: "Liked by user",
            matchReasons: ["Liked by user"],
          }));
        const likedSet = new Set(likedProfiles.map((p) => p.id));

        return {
          bestProfile: likedProfiles[0],
          suggestions: [
            ...likedProfiles,
            ...suggestions.filter((p) => !likedSet.has(p.id)),
          ].slice(0, 10),
          matchCriteria: "Liked profile",
        };
      }
    }

    if (!suggestions.length) {
      return {
        bestProfile: null,
        suggestions: [],
        matchCriteria: "No matching profiles",
      };
    }

    return {
      bestProfile: suggestions[0],
      suggestions,
      matchCriteria: suggestions[0].matchReasons.join(", "),
    };
  } catch (err) {
    console.error("❌ selectBestFictionalProfile():", err);
    return {
      bestProfile: null,
      suggestions: [],
      matchCriteria: "Matching error",
    };
  }
}

// ==========================
// POKER QUEUE ENDPOINTS
// ==========================

// Clean up expired assignments (older than 5 minutes)
const { data: expiredUsers, error: expiredError } = await supabase
  .from("poke_queue")
  .update({
    status: "pending",
    assigned_poker_id: null,
    assigned_at: null,
    expires_at: null,
  })
  .eq("status", "assigned")
  .lt("expires_at", new Date().toISOString())
  .select();

if (expiredUsers && expiredUsers.length > 0) {
  console.log(`🧹 Cleaned up ${expiredUsers.length} expired assignments`);
}

// Get next user for poker
app.get("/poker/next-user", async (req, res) => {
  try {
    const { operator_id } = req.query;

    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }

    // Check if operator is a poker
    const { data: operator, error: opError } = await supabase
      .from("operator_accounts")
      .select("operator_type")
      .eq("id", operator_id)
      .single();

    if (opError || !operator || operator.operator_type !== "poke") {
      return res.status(403).json({ error: "Not authorized as poker" });
    }

    const pausedPoke = await pausedReply("poke", { hasUser: false });
    if (pausedPoke) return res.json(pausedPoke);

    // Check if poker has an assigned user
    const { data: assigned, error: assignedError } = await supabase
      .from("poke_queue")
      .select("*")
      .eq("assigned_poker_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .maybeSingle();

    if (assignedError) throw assignedError;

    if (assigned) {
      // Get selected fictional profile
      const { bestProfile, suggestions } = await selectBestFictionalProfile({
        user_profile_id: assigned.user_profile_id,
        liked_fictional_ids: assigned.liked_fictional_ids,
        user_interests: assigned.user_interests,
        user_country: assigned.user_country,
        user_city: assigned.user_city,
        user_state: assigned.user_state,
        user_age: assigned.user_age,
      });

      return res.json({
        hasUser: true,
        type: "assigned",
        queueId: assigned.id,
        user: {
          id: assigned.user_profile_id,
          display_name: assigned.user_display_name,
          age: assigned.user_age,
          country: assigned.user_country,
          city: assigned.user_city,
          state: assigned.user_state,
          interests: assigned.user_interests,
          liked_fictional_ids: assigned.liked_fictional_ids,
          liked_fictional_names: assigned.liked_fictional_names,
        },
        suggestedFictional: bestProfile,
        suggestedProfiles: suggestions,
        expiresAt: assigned.expires_at,
      });
    }

    // Get next pending user
    const { data: pending, error: pendingError } = await supabase
      .from("poke_queue")
      .select("*")
      .eq("status", "pending")
      .order("created_at", { ascending: true })
      .limit(1)
      .maybeSingle();

    if (pendingError) throw pendingError;

    if (!pending) {
      return res.json({ hasUser: false, message: "No new users available" });
    }

    // Select best fictional profile for this user
    const { bestProfile, suggestions } = await selectBestFictionalProfile({
      user_profile_id: pending.user_profile_id,
      liked_fictional_ids: pending.liked_fictional_ids,
      user_interests: pending.user_interests,
      user_country: pending.user_country,
      user_city: pending.user_city,
      user_state: pending.user_state,
      user_age: pending.user_age,
    });

    if (!bestProfile) {
      return res.json({
        hasUser: false,
        message: "No fictional profiles available",
      });
    }

    // Assign user to this poker with 5-minute lock
    const expiresAt = new Date();
    expiresAt.setMinutes(expiresAt.getMinutes() + 10); // pokers get 10 minutes

    const { data: updated, error: updateError } = await supabase
      .from("poke_queue")
      .update({
        status: "assigned",
        assigned_poker_id: operator_id,
        assigned_at: new Date().toISOString(),
        expires_at: expiresAt.toISOString(),
      })
      .eq("id", pending.id)
      .eq("status", "pending")
      .select()
      .single();

    if (updateError) throw updateError;

    return res.json({
      hasUser: true,
      type: "new",
      queueId: updated.id,
      user: {
        id: updated.user_profile_id,
        display_name: updated.user_display_name,
        age: updated.user_age,
        country: updated.user_country,
        city: updated.user_city,
        state: updated.user_state,
        interests: updated.user_interests,
        liked_fictional_ids: updated.liked_fictional_ids,
        liked_fictional_names: updated.liked_fictional_names,
      },
      suggestedFictional: bestProfile,
      suggestedProfiles: suggestions,
      expiresAt: expiresAt.toISOString(),
    });
  } catch (err) {
    console.error("Poker next user error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Send flirt message from poker
// Send flirt message from poker
app.post("/poker/send-flirt", async (req, res) => {
  try {
    const { queue_id, fictional_profile_id } = req.body;
    const operator_id = req.operator.id;
    const content = typeof req.body.content === "string" ? req.body.content.trim() : "";

    if (!queue_id || !fictional_profile_id || !content) {
      return res.status(400).json({ error: "Missing required fields" });
    }

    // The profile must be a live one
    const { data: fp, error: fpErr } = await supabase
      .from("fictional_profiles")
      .select("id, is_deleted")
      .eq("id", fictional_profile_id)
      .maybeSingle();
    if (fpErr) throw fpErr;
    if (!fp || fp.is_deleted) {
      return res.status(400).json({ error: "That profile is not available." });
    }

    const { canSend } = await validateOperatorMessage(supabase, content, operator_id);
    if (!canSend) {
      return res.status(403).json({
        error: "Message blocked - contact information detected. Your account has been flagged.",
        logout: true,
        message_blocked: true,
      });
    }

    // Claim: close this poker's hold in one step. The member comes from
    // the held queue item, never the request. A second tab, double click
    // or an expired hold gets "time ran out".
    const { data: pokeClaim, error: pokeClaimErr } = await supabase
      .from("poke_queue")
      .update({ status: "completed" })
      .eq("id", queue_id)
      .eq("assigned_poker_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .select("id, user_profile_id");
    if (pokeClaimErr) throw pokeClaimErr;
    if (!pokeClaim?.length) return res.status(409).json(HOLD_LOST);
    const user_profile_id = pokeClaim[0].user_profile_id;
    const releasePoke = () =>
      supabase
        .from("poke_queue")
        .update({ status: "assigned" })
        .eq("id", queue_id)
        .eq("status", "completed");

    // ✅ Use service role client to bypass RLS
    // supabase is already initialized with SERVICE_ROLE_KEY at the top of your index.js

    // Check if conversation already exists
    let conversationId;
    const { data: existingConv, error: existingError } = await supabase
      .from("conversations")
      .select("id")
      .eq("user_id", user_profile_id)
      .eq("fictional_profile_id", fictional_profile_id)
      .maybeSingle();

    if (existingError && existingError.code !== "PGRST116") {
      // PGRST116 = not found, that's fine
      throw existingError;
    }

    if (existingConv) {
      conversationId = existingConv.id;
      console.log(`✅ Using existing conversation: ${conversationId}`);
    } else {
      // ✅ INSERT new conversation (bypass RLS with service role)
      const { data: newConv, error: convError } = await supabase
        .from("conversations")
        .insert({
          user_id: user_profile_id,
          fictional_profile_id: fictional_profile_id,
          started_by_flirt: true,
          created_at: new Date().toISOString(),
        })
        .select()
        .single();

      if (convError) {
        console.error("❌ Conversation creation error:", convError);
        await releasePoke();
        throw convError;
      }

      conversationId = newConv.id;
      console.log(`✅ Created new conversation: ${conversationId}`);
    }

    // Insert flirt message
    const { data: message, error: insertError } = await supabase
      .from("messages")
      .insert({
        conversation_id: conversationId,
        sender_type: "fictional",
        sender_fictional_id: fictional_profile_id,
        content: content,
        direction: "fictional_to_user",
        credit_cost: 0,
        operator_id: operator_id,
        is_flirt: true,
        created_at: new Date().toISOString(),
      })
      .select()
      .single();

    if (insertError) {
      console.error("❌ Message insert error:", insertError);
      await releasePoke();
      throw insertError;
    }

    console.log(`✅ Flirt message inserted: ${message.id}`);

    // Get the user's auth email
    const { data: profileData, error: profileError } = await supabase
      .from("user_profiles")
      .select("*")
      .eq("id", user_profile_id)
      .single();

    if (
      !profileError &&
      profileData?.user_id &&
      wantsEmail(profileData, "messages")
    ) {
      try {
        // Get Auth user
        const {
          data: { user },
          error: authError,
        } = await supabase.auth.admin.getUserById(profileData.user_id);

        if (!authError && user?.email) {
          // Get fictional profile info
          const { data: fictionalProfile } = await supabase
            .from("fictional_profiles")
            .select(
              `
    display_name,
    age,
    city,
    country,
    image_url
  `,
            )
            .eq("id", fictional_profile_id)
            .single();

          await sendNewMessageEmail({
            to: user.email,

            senderName: fictionalProfile?.display_name || "Someone",

            senderAge: fictionalProfile?.age,

            senderLocation: [fictionalProfile?.city, fictionalProfile?.country]
              .filter(Boolean)
              .join(", "),

            senderPhoto: fictionalProfile?.image_url,

            preview: content,

            unsubscribeUrl: unsubscribeUrl(user_profile_id, "messages"),
          });
          console.log("📧 Email notification sent to", user.email);
        }
      } catch (emailErr) {
        console.error("Email notification failed:", emailErr);
      }
    }

    // Update conversation last message
    await supabase
      .from("conversations")
      .update({
        last_message_at: message.created_at,
        last_message_sender_id: fictional_profile_id,
        last_message_preview: content.substring(0, 50),
        last_message_sender_type: "fictional",
      })
      .eq("id", conversationId);

    // ✅ Mark conversation as read for the user
    // This ensures the user sees the message as unread (since it's new)
    // Wait - actually for a flirt message, we want it to show as UNREAD for the user
    // So we DON'T mark it as read for the user (they haven't seen it yet)

    // (The poke queue item was already marked completed by the claim above.)

    res.json({
      success: true,
      message,
      conversationId,
      is_new_conversation: !existingConv,
    });
  } catch (err) {
    console.error("❌ Send flirt error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Release assigned user back to queue (when poker logs out or stops)
app.post("/poker/release-user", async (req, res) => {
  try {
    const { queue_id, operator_id } = req.body;

    if (!queue_id) {
      return res.status(400).json({ error: "Missing queue_id" });
    }

    console.log(
      `🔄 Releasing user ${queue_id} from poker ${operator_id} back to queue`,
    );

    // Update the poke_queue - set status back to pending
    const { data, error } = await supabase
      .from("poke_queue")
      .update({
        status: "pending",
        assigned_poker_id: null,
        assigned_at: null,
        expires_at: null,
      })
      .eq("id", queue_id)
      .eq("assigned_poker_id", req.operator.id)
      .eq("status", "assigned")
      .select();

    if (error) throw error;

    if (data && data.length > 0) {
      console.log(`✅ User ${queue_id} released successfully`);
    } else {
      console.log(`⚠️ User ${queue_id} was not in assigned state`);
    }

    res.json({ success: true, message: "User released back to queue" });
  } catch (err) {
    console.error("Release user error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// STOPPED OPERATOR ENDPOINTS
// ==========================

// In server/index.js - Add endpoint for stopped operators to send messages

// Send re-engagement message from stopped operator
app.post("/stopped/send-message", async (req, res) => {
  try {
    const { queue_id, conversation_id } = req.body;
    const operator_id = req.operator.id;
    const content = typeof req.body.content === "string" ? req.body.content : "";

    // Drop any attached photo while photo sending is paused
    const image_url = PRIVATE_PHOTOS_ENABLED ? req.body.image_url || null : null;

    if (!queue_id || !conversation_id || !content) {
      return res.status(400).json({
        error: "Missing required fields",
      });
    }

    // Sender comes from the conversation, never the request
    const { data: conv, error: convErr } = await supabase
      .from("conversations")
      .select("id, fictional_profile_id")
      .eq("id", conversation_id)
      .maybeSingle();
    if (convErr) throw convErr;
    if (!conv) return res.status(404).json({ error: "Conversation not found." });
    const fictional_profile_id = conv.fictional_profile_id;

    let photo = null;
    if (image_url) {
      photo = await profilePhotoByUrl(fictional_profile_id, image_url);
      if (!photo) {
        return res.status(400).json({ error: "That photo does not belong to this profile." });
      }
    }

    const { canSend } = await validateOperatorMessage(supabase, content, operator_id);
    if (!canSend) {
      return res.status(403).json({
        error: "Message blocked - contact information detected. Your account has been flagged.",
        logout: true,
        message_blocked: true,
      });
    }

    // ------------------------------------------------------------
    // 1. Claim: take the stopped item off the queue in one step. Only
    //    the operator holding it (not expired) can; a second tab or
    //    double click gets "time ran out".
    // ------------------------------------------------------------
    const { data: claimedRows, error: claimErr } = await supabase
      .from("stopped_queue")
      .delete()
      .eq("id", queue_id)
      .eq("conversation_id", conversation_id)
      .eq("assigned_operator_id", operator_id)
      .eq("status", "assigned")
      .gte("expires_at", new Date().toISOString())
      .select();
    if (claimErr) throw claimErr;
    if (!claimedRows?.length) return res.status(409).json(HOLD_LOST);

    // ------------------------------------------------------------
    // 2. Insert the stopped/re-engagement message
    // ------------------------------------------------------------
    const { data: message, error: insertError } = await supabase
      .from("messages")
      .insert({
        conversation_id: conversation_id,
        sender_type: "fictional",
        sender_fictional_id: fictional_profile_id,
        content: content,
        image_url: photo ? photo.image_url : null,
        direction: "fictional_to_user",
        credit_cost: 0,
        operator_id: operator_id,
        is_reengagement: true,
      })
      .select()
      .single();

    if (insertError) {
      // Put the item back so the operator can try again
      await supabase.from("stopped_queue").insert(claimedRows[0]);
      console.error("Stopped message insert error:", insertError);
      return res.status(500).json({ error: "Could not send the message. Please try again." });
    }

    if (photo) {
      await supabase.from("photo_sent_log").insert({
        photo_id: photo.id,
        conversation_id,
        sent_by_operator_id: operator_id,
        message_id: message.id,
        sent_at: new Date().toISOString(),
      });
    }

    console.log(`✅ Stopped message inserted: ${message.id}`);

    // ------------------------------------------------------------
    // 2. Increment stopped_attempts
    //
    // IMPORTANT:
    // We only do this AFTER the message was successfully inserted.
    // Therefore, merely entering the stopped queue does NOT consume
    // one of the two attempts.
    // ------------------------------------------------------------
    const { data: updatedConversation, error: conversationError } =
      await supabase
        .from("conversations")
        .update({
          last_message_at: message.created_at,
          last_message_sender_id: fictional_profile_id,
          last_message_preview: content.substring(0, 50),
        })
        .eq("id", conversation_id)
        .select("id, stopped_attempts")
        .single();

    if (conversationError) {
      console.error("❌ Conversation update error:", conversationError);
      throw conversationError;
    }

    // ------------------------------------------------------------
    // 3. Increment the stopped attempt counter
    // ------------------------------------------------------------
    //
    // We use a Postgres RPC so the increment happens atomically.
    //
    const { data: attemptData, error: attemptError } = await supabase.rpc(
      "increment_stopped_attempts",
      {
        p_conversation_id: conversation_id,
      },
    );

    if (attemptError) {
      console.error("❌ Failed to increment stopped_attempts:", attemptError);
      throw attemptError;
    }

    console.log(
      `🔄 Conversation ${conversation_id} stopped attempt #${attemptData}`,
    );

    // (The stopped queue item was already removed by the claim above.)

    // ------------------------------------------------------------
    // 5. Return success
    // ------------------------------------------------------------
    res.json({
      success: true,
      message,
      stopped_attempts: attemptData,
    });
  } catch (err) {
    console.error("❌ Send stopped message error:", err);

    res.status(500).json({
      error: err.message,
    });
  }
});

// Release stopped conversation (if operator stops chatting)
app.post("/stopped/release", async (req, res) => {
  try {
    const { queue_id } = req.body;

    if (!queue_id) {
      return res.status(400).json({ error: "Missing queue_id" });
    }

    await supabase
      .from("stopped_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
      })
      .eq("id", queue_id)
      .eq("assigned_operator_id", req.operator.id)
      .eq("status", "assigned");

    res.json({ success: true });
  } catch (err) {
    console.error("Release stopped error:", err);
    res.status(500).json({ error: err.message });
  }
});

async function populateStoppedQueue() {
  try {
    console.log("🔍 Checking stopped conversations...");

    const cutoff = new Date(Date.now() - 48 * 60 * 60 * 1000).toISOString();

    // Latest fictional messages older than 48 hours
    const { data: latestMessages, error } = await supabase.rpc(
      "get_stopped_candidates",
      {
        p_cutoff: cutoff,
      },
    );

    if (error) throw error;

    if (!latestMessages?.length) {
      console.log("✅ No stopped conversations.");
      return;
    }

    for (const row of latestMessages) {
      const { error: insertError } = await supabase
        .from("stopped_queue")
        .insert({
          conversation_id: row.conversation_id,
          user_profile_id: row.user_id,
          fictional_profile_id: row.fictional_profile_id,
          status: "pending",
        });

      if (insertError) {
        // Ignore duplicate queue entries
        if (insertError.code !== "23505") {
          console.error(insertError);
        }
      } else {
        console.log(`✅ Queued conversation ${row.conversation_id}`);
      }
    }
  } catch (err) {
    console.error("populateStoppedQueue()", err);
  }
}

// ==========================
// MANAGER PAGING HELPERS
// ==========================
// PostgREST returns at most 1,000 rows per request. Manager totals use
// { count: "exact", head: true }; lists/aggregations that really need every
// row page through with .range() using a stable .order().
const MANAGER_PAGE_SIZE = 1000;
const MANAGER_ID_CHUNK = 200; // keeps .in() URLs well under the length limit

// build() must return a fresh query (with a stable .order()) on every call
async function fetchAllPages(build) {
  const rows = [];
  for (let from = 0; ; from += MANAGER_PAGE_SIZE) {
    const { data, error } = await build().range(
      from,
      from + MANAGER_PAGE_SIZE - 1,
    );
    if (error) throw error;
    rows.push(...(data || []));
    if (!data || data.length < MANAGER_PAGE_SIZE) break;
  }
  return rows;
}

function chunkIds(ids, size = MANAGER_ID_CHUNK) {
  const chunks = [];
  for (let i = 0; i < ids.length; i += size) chunks.push(ids.slice(i, i + size));
  return chunks;
}

// All rows whose `column` is in `ids`, chunked and paged.
// build(chunk) must return a fresh, ordered query for that chunk.
async function fetchAllByIds(ids, build) {
  const rows = [];
  for (const chunk of chunkIds([...new Set(ids.filter(Boolean))])) {
    rows.push(...(await fetchAllPages(() => build(chunk))));
  }
  return rows;
}

// Exact row count without downloading rows
async function countRows(build) {
  const { count, error } = await build();
  if (error) throw error;
  return count || 0;
}

// ==========================
// SIMPLIFIED MANAGER API ENDPOINTS
// ==========================
app.get("/manager/analytics", async (req, res) => {
  try {
    const { country = "all" } = req.query;
    // "custom" or garbage used to produce an Invalid Date and a 500
    const days = Math.min(366, Math.max(1, parseInt(req.query.days) || 30));

    console.log("📊 Analytics request:", { country, days });

    const startDate = new Date();
    startDate.setDate(startDate.getDate() - days);
    const startIso = startDate.toISOString();

    const emptyResponse = {
      totals: {
        sent: 0,
        reported: 0,
        responseRatio: 0,
        userMessages: 0,
        responses: 0,
      },
      chart: { labels: [], sent: [], responses: [], reported: [] },
    };

    // Country filter: users of that country -> their conversations
    let userIds = null;
    let reporterIds = null;
    let convChunks = [null]; // null = no conversation filter
    if (country && country !== "all") {
      const users = await fetchAllPages(() =>
        supabase
          .from("user_profiles")
          .select("id, user_id")
          .eq("country", country)
          .order("id"),
      );
      userIds = users.map((u) => u.id);
      // reports.reporter_profile_id holds either the profile id or auth id
      reporterIds = new Set(users.flatMap((u) => [u.id, u.user_id]));
      if (userIds.length === 0) return res.json(emptyResponse);

      const convs = await fetchAllByIds(userIds, (chunk) =>
        supabase
          .from("conversations")
          .select("id")
          .in("user_id", chunk)
          .order("id"),
      );
      const convIds = convs.map((c) => c.id);
      if (convIds.length === 0) return res.json(emptyResponse);
      convChunks = chunkIds(convIds);
    }

    const scoped = (query, chunk) => {
      query = query.gte("created_at", startIso);
      return chunk ? query.in("conversation_id", chunk) : query;
    };

    // Exact totals (summed over conversation chunks when filtering by country)
    const countMessages = async (senderType) => {
      let total = 0;
      for (const chunk of convChunks) {
        total += await countRows(() => {
          let q = scoped(
            supabase
              .from("messages")
              .select("id", { count: "exact", head: true }),
            chunk,
          );
          return senderType ? q.eq("sender_type", senderType) : q;
        });
      }
      return total;
    };

    const [totalSent, userMessages, responses] = await Promise.all([
      countMessages(null),
      countMessages("real_user"),
      countMessages("fictional"),
    ]);
    const responseRatio =
      userMessages > 0 ? ((responses / userMessages) * 100).toFixed(1) : 0;

    // Per-day chart needs every row in the window: page through them
    const messages = [];
    for (const chunk of convChunks) {
      messages.push(
        ...(await fetchAllPages(() =>
          scoped(
            supabase.from("messages").select("id, created_at, sender_type"),
            chunk,
          )
            .order("created_at", { ascending: true })
            .order("id", { ascending: true }),
        )),
      );
    }

    // Reports in the same window (was hard-coded to 0)
    let reports = await fetchAllPages(() =>
      supabase
        .from("reports")
        .select("id, reported_at, reporter_profile_id")
        .gte("reported_at", startIso)
        .order("reported_at", { ascending: true })
        .order("id", { ascending: true }),
    );
    if (reporterIds) {
      reports = reports.filter((r) => reporterIds.has(r.reporter_profile_id));
    }

    // Prepare chart data by date
    const chartData = {};
    const day = (date) => {
      if (!chartData[date]) {
        chartData[date] = { sent: 0, responses: 0, reported: 0 };
      }
      return chartData[date];
    };
    messages.forEach((msg) => {
      const bucket = day(msg.created_at.split("T")[0]);
      bucket.sent++;
      if (msg.sender_type === "fictional") bucket.responses++;
    });
    reports.forEach((r) => {
      if (r.reported_at) day(r.reported_at.split("T")[0]).reported++;
    });

    const labels = Object.keys(chartData).sort();

    console.log(`✅ Found ${totalSent} messages for country: ${country}`);

    res.json({
      totals: {
        sent: totalSent,
        reported: reports.length,
        responseRatio: parseFloat(responseRatio),
        userMessages,
        responses,
      },
      chart: {
        labels,
        sent: labels.map((d) => chartData[d].sent),
        responses: labels.map((d) => chartData[d].responses),
        reported: labels.map((d) => chartData[d].reported),
      },
    });
  } catch (err) {
    console.error("Analytics error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Get operators list with search and operator_type filter
app.get("/manager/conversations", async (req, res) => {
  try {
    const {
      country = "all",
      page = 1,
      limit = 20,
      startDate = "",
      endDate = "",
      search = "",
      operator_type = "all",
    } = req.query;

    console.log("📊 Conversations request:", {
      country,
      page,
      limit,
      startDate,
      endDate,
      search,
      operator_type,
    });

    const pageNum = Math.max(1, parseInt(page) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(limit) || 20));
    const from = (pageNum - 1) * pageSize;
    const to = from + pageSize - 1;

    // ✅ STEP 1: conversations matching the date filters
    const conversationsQuery = (columns, options) => {
      let query = supabase.from("conversations").select(columns, options);
      if (startDate) {
        const startDateTime = new Date(startDate);
        startDateTime.setHours(0, 0, 0, 0);
        query = query.gte("created_at", startDateTime.toISOString());
      }
      if (endDate) {
        const endDateTime = new Date(endDate);
        endDateTime.setHours(23, 59, 59, 999);
        query = query.lte("created_at", endDateTime.toISOString());
      }
      return query
        .order("created_at", { ascending: false })
        .order("id", { ascending: false });
    };

    const hasSearch = search && search.trim() !== "";
    const convTeam = teamOperatorIds(req);
    const convTeamSet = convTeam ? new Set(convTeam) : null;
    const needsInMemoryFilter =
      (operator_type && operator_type !== "all") ||
      (country && country !== "all") ||
      hasSearch ||
      !!convTeamSet;

    let paginatedConversations;
    let totalFiltered;
    let userMap = new Map();
    let fictionalMap = new Map();

    if (!needsInMemoryFilter) {
      // ✅ Only date filters: exact count + DB paging (no 1,000-row cap)
      const { data, error, count } = await conversationsQuery(
        "id, created_at, user_id, fictional_profile_id",
        { count: "exact" },
      ).range(from, to);

      if (error) {
        console.error("Conversations error:", error);
        return res.status(500).json({ error: error.message });
      }
      paginatedConversations = data || [];
      totalFiltered = count || 0;
    } else {
      // ✅ STEP 2: every matching conversation, paged 1,000 at a time
      const allConversations = await fetchAllPages(() =>
        conversationsQuery("id, created_at, user_id, fictional_profile_id"),
      );

      // ✅ STEP 3: profiles needed for the country/search filters
      if ((country && country !== "all") || hasSearch) {
        const users = await fetchAllByIds(
          allConversations.map((c) => c.user_id),
          (chunk) =>
            supabase
              .from("user_profiles")
              .select("id, display_name, email, country")
              .in("id", chunk)
              .order("id"),
        );
        users.forEach((u) => userMap.set(u.id, u));

        const fictionals = await fetchAllByIds(
          allConversations.map((c) => c.fictional_profile_id),
          (chunk) =>
            supabase
              .from("fictional_profiles")
              .select("id, display_name, country")
              .in("id", chunk)
              .order("id"),
        );
        fictionals.forEach((f) => fictionalMap.set(f.id, f));
      }

      // ✅ STEP 4: latest replying operator per conversation (type filter only)
      const conversationOperatorMap = new Map();
      const operatorTypeMap = new Map();
      if ((operator_type && operator_type !== "all") || convTeamSet) {
        const replies = await fetchAllByIds(
          allConversations.map((c) => c.id),
          (chunk) =>
            supabase
              .from("messages")
              .select("id, conversation_id, operator_id")
              .in("conversation_id", chunk)
              .eq("sender_type", "fictional")
              .order("created_at", { ascending: false })
              .order("id", { ascending: false }),
        );
        // Chunks are disjoint by conversation, so the first hit is the latest
        replies.forEach((msg) => {
          if (
            msg.operator_id &&
            !conversationOperatorMap.has(msg.conversation_id)
          ) {
            conversationOperatorMap.set(msg.conversation_id, msg.operator_id);
          }
        });

        const operators = await fetchAllByIds(
          [...conversationOperatorMap.values()],
          (chunk) =>
            supabase
              .from("operator_accounts")
              .select("id, operator_type")
              .in("id", chunk)
              .order("id"),
        );
        operators.forEach((o) => operatorTypeMap.set(o.id, o.operator_type));
      }

      // ✅ STEP 5: apply the filters
      let filtered = allConversations;

      // Team-limited managers: conversations last answered by their team
      if (convTeamSet) {
        filtered = filtered.filter((conv) =>
          convTeamSet.has(conversationOperatorMap.get(conv.id)),
        );
      }

      if (operator_type && operator_type !== "all") {
        filtered = filtered.filter((conv) => {
          const opId = conversationOperatorMap.get(conv.id);
          return opId ? operatorTypeMap.get(opId) === operator_type : false;
        });
      }

      if (country && country !== "all") {
        filtered = filtered.filter((conv) => {
          const user = userMap.get(conv.user_id);
          const fictional = fictionalMap.get(conv.fictional_profile_id);
          return user?.country === country || fictional?.country === country;
        });
      }

      if (hasSearch) {
        const searchLower = search.toLowerCase();
        filtered = filtered.filter((conv) => {
          const user = userMap.get(conv.user_id);
          const fictional = fictionalMap.get(conv.fictional_profile_id);
          return (
            user?.display_name?.toLowerCase().includes(searchLower) ||
            user?.email?.toLowerCase().includes(searchLower) ||
            fictional?.display_name?.toLowerCase().includes(searchLower)
          );
        });
      }

      // ✅ STEP 6: paginate (slice end is exclusive, so to + 1)
      totalFiltered = filtered.length;
      paginatedConversations = filtered.slice(from, to + 1);
    }

    const totalPages = Math.ceil(totalFiltered / pageSize);

    if (paginatedConversations.length === 0) {
      return res.json({
        conversations: [],
        total: totalFiltered,
        page: pageNum,
        totalPages,
      });
    }

    // Full profiles for the rows on this page only
    userMap = new Map();
    fictionalMap = new Map();
    const pageUserIds = [
      ...new Set(paginatedConversations.map((c) => c.user_id).filter(Boolean)),
    ];
    const pageFictionalIds = [
      ...new Set(
        paginatedConversations
          .map((c) => c.fictional_profile_id)
          .filter(Boolean),
      ),
    ];
    if (pageUserIds.length > 0) {
      const { data: users } = await supabase
        .from("user_profiles")
        .select("*")
        .in("id", pageUserIds);
      users?.forEach((u) => userMap.set(u.id, u));
    }
    if (pageFictionalIds.length > 0) {
      const { data: fictionals } = await supabase
        .from("fictional_profiles")
        .select("*")
        .in("id", pageFictionalIds);
      fictionals?.forEach((f) => fictionalMap.set(f.id, f));
    }

    // ✅ STEP 7: Get full details for paginated conversations
    const conversationsWithDetails = [];

    // ✅ NEW: Get user IDs for credits
    const paginatedUserIds = pageUserIds;

    // ✅ NEW: Fetch credits for all users in one query
    let creditsMap = new Map();
    if (paginatedUserIds.length > 0) {
      const { data: credits } = await serviceSupabase
        .from("credits")
        .select("*")
        .in("user_id", paginatedUserIds);
      credits?.forEach((c) => creditsMap.set(c.user_id, c));
    }

    // ✅ NEW: Fetch transactions if you have a transactions table
    let transactionsMap = new Map();
    // If you have a transactions table, fetch them here
    // const { data: transactions } = await supabase
    //   .from("credit_transactions")
    //   .select("*")
    //   .in("user_id", paginatedUserIds)
    //   .order("created_at", { ascending: false });
    // transactions?.forEach(tx => {
    //   if (!transactionsMap.has(tx.user_id)) {
    //     transactionsMap.set(tx.user_id, []);
    //   }
    //   transactionsMap.get(tx.user_id).push(tx);
    // });

    for (const conv of paginatedConversations) {
      const user = userMap.get(conv.user_id);
      const fictional = fictionalMap.get(conv.fictional_profile_id);

      // Get messages (paged: long conversations can exceed 1,000 rows)
      const messages = await fetchAllPages(() =>
        supabase
          .from("messages")
          .select(
            `
          *,
          operator_accounts!operator_id (
            id,
            username,
            full_name,
            operator_type
          )
        `,
          )
          .eq("conversation_id", conv.id)
          .order("created_at", { ascending: true })
          .order("id", { ascending: true }),
      );

      // Get latest message
      const { data: latestMessage } = await supabase
        .from("messages")
        .select("id, operator_id, created_at, content")
        .eq("conversation_id", conv.id)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();

      let operator = null;
      let operatorTypeValue = null;

      if (latestMessage?.operator_id) {
        const { data: opData } = await supabase
          .from("operator_accounts")
          .select("id, username, full_name, email, operator_type")
          .eq("id", latestMessage.operator_id)
          .single();
        operator = opData;
        operatorTypeValue = opData?.operator_type;
      }

      // ✅ NEW: Get credits for this user
      const userCredits = creditsMap.get(conv.user_id) || null;
      const userTransactions = transactionsMap.get(conv.user_id) || [];

      conversationsWithDetails.push({
        id: conv.id,
        created_at: conv.created_at,
        last_message_at: latestMessage?.created_at || conv.created_at,
        last_message_preview:
          latestMessage?.content?.substring(0, 50) || "No messages",
        user_profiles: user,
        fictional_profiles: fictional,
        operator: operator,
        operator_type: operatorTypeValue,
        messages: messages || [],
        // ✅ NEW: Add credits data
        user_credits: userCredits,
        transactions: userTransactions,
      });
    }

    console.log(
      `✅ Found ${totalFiltered} conversations, showing page ${pageNum} of ${totalPages}`,
    );

    res.json({
      conversations: conversationsWithDetails,
      total: totalFiltered,
      page: pageNum,
      totalPages: totalPages,
    });
  } catch (err) {
    console.error("Conversations API error:", err);
    res.status(500).json({ error: err.message });
  }
});
// app.get("/manager/conversations", async (req, res) => {
//   try {
//     const {
//       country = "all",
//       page = 1,
//       limit = 20,
//       startDate = "",
//       endDate = "",
//       search = "",
//       operator_type = "all",
//     } = req.query;

//     console.log("📊 Conversations request:", {
//       country,
//       page,
//       limit,
//       startDate,
//       endDate,
//       search,
//       operator_type,
//     });

//     const from = (parseInt(page) - 1) * parseInt(limit);
//     const to = from + parseInt(limit) - 1;

//     // ✅ STEP 1: First, get the conversation IDs that match all filters
//     let query = supabase
//       .from("conversations")
//       .select(
//         `
//         id,
//         created_at,
//         user_id,
//         fictional_profile_id
//       `,
//         { count: "exact" },
//       )
//       .order("created_at", { ascending: false });

//     // Apply date filters
//     if (startDate) {
//       const startDateTime = new Date(startDate);
//       startDateTime.setHours(0, 0, 0, 0);
//       query = query.gte("created_at", startDateTime.toISOString());
//     }

//     if (endDate) {
//       const endDateTime = new Date(endDate);
//       endDateTime.setHours(23, 59, 59, 999);
//       query = query.lte("created_at", endDateTime.toISOString());
//     }

//     // ✅ STEP 2: Get ALL matching conversations (with count)
//     const { data: allConversations, error, count } = await query;

//     if (error) {
//       console.error("Conversations error:", error);
//       return res.status(500).json({ error: error.message });
//     }

//     if (!allConversations || allConversations.length === 0) {
//       return res.json({
//         conversations: [],
//         total: 0,
//         page: parseInt(page),
//         totalPages: 0,
//       });
//     }

//     // ✅ STEP 3: Filter conversation IDs based on operator_type, country, search
//     let filteredIds = allConversations.map((c) => c.id);

//     // Get all users and fictionals for filtering
//     const userIds = [
//       ...new Set(allConversations.map((c) => c.user_id).filter(Boolean)),
//     ];
//     const fictionalIds = [
//       ...new Set(
//         allConversations.map((c) => c.fictional_profile_id).filter(Boolean),
//       ),
//     ];

//     let userMap = new Map();
//     let fictionalMap = new Map();

//     if (userIds.length > 0) {
//       const { data: users } = await supabase
//         .from("user_profiles")
//         .select("*")
//         .in("id", userIds);
//       users?.forEach((u) => userMap.set(u.id, u));
//     }

//     if (fictionalIds.length > 0) {
//       const { data: fictionals } = await supabase
//         .from("fictional_profiles")
//         .select("*")
//         .in("id", fictionalIds);
//       fictionals?.forEach((f) => fictionalMap.set(f.id, f));
//     }

//     // ✅ STEP 4: Get operator type for each conversation
//     let conversationOperatorMap = new Map();
//     const convIds = allConversations.map((c) => c.id);

//     if (convIds.length > 0) {
//       const { data: messages } = await supabase
//         .from("messages")
//         .select("conversation_id, operator_id")
//         .in("conversation_id", convIds)
//         .eq("sender_type", "fictional")
//         .order("created_at", { ascending: false });

//       // Get the latest operator for each conversation
//       const seen = new Set();
//       messages?.forEach((msg) => {
//         if (!seen.has(msg.conversation_id) && msg.operator_id) {
//           seen.add(msg.conversation_id);
//           conversationOperatorMap.set(msg.conversation_id, msg.operator_id);
//         }
//       });
//     }

//     // Get operator types
//     const operatorIds = [...new Set(conversationOperatorMap.values())];
//     let operatorTypeMap = new Map();
//     if (operatorIds.length > 0) {
//       const { data: operators } = await supabase
//         .from("operator_accounts")
//         .select("id, operator_type")
//         .in("id", operatorIds);
//       operators?.forEach((o) => operatorTypeMap.set(o.id, o.operator_type));
//     }

//     // ✅ STEP 5: Apply filters to determine which conversation IDs to keep
//     let finalIds = allConversations.map((c) => c.id);

//     // Filter by operator_type
//     if (operator_type && operator_type !== "all") {
//       finalIds = finalIds.filter((id) => {
//         const opId = conversationOperatorMap.get(id);
//         return opId ? operatorTypeMap.get(opId) === operator_type : false;
//       });
//     }

//     // Filter by country
//     if (country && country !== "all") {
//       finalIds = finalIds.filter((id) => {
//         const conv = allConversations.find((c) => c.id === id);
//         if (!conv) return false;
//         const user = userMap.get(conv.user_id);
//         const fictional = fictionalMap.get(conv.fictional_profile_id);
//         return user?.country === country || fictional?.country === country;
//       });
//     }

//     // Filter by search
//     if (search && search.trim() !== "") {
//       const searchLower = search.toLowerCase();
//       finalIds = finalIds.filter((id) => {
//         const conv = allConversations.find((c) => c.id === id);
//         if (!conv) return false;
//         const user = userMap.get(conv.user_id);
//         const fictional = fictionalMap.get(conv.fictional_profile_id);
//         return (
//           user?.display_name?.toLowerCase().includes(searchLower) ||
//           user?.email?.toLowerCase().includes(searchLower) ||
//           fictional?.display_name?.toLowerCase().includes(searchLower)
//         );
//       });
//     }

//     // ✅ STEP 6: Paginate the filtered IDs
//     const totalFiltered = finalIds.length;
//     const totalPages = Math.ceil(totalFiltered / parseInt(limit));
//     const paginatedIds = finalIds.slice(from, to);

//     // ✅ STEP 7: Get full details for paginated conversations
//     const conversationsWithDetails = [];

//     for (const id of paginatedIds) {
//       const conv = allConversations.find((c) => c.id === id);
//       if (!conv) continue;

//       const user = userMap.get(conv.user_id);
//       const fictional = fictionalMap.get(conv.fictional_profile_id);

//       // Get messages
//       const { data: messages } = await supabase
//         .from("messages")
//         .select(
//           `
//           *,
//           operator_accounts!operator_id (
//             id,
//             username,
//             full_name,
//             operator_type
//           )
//         `,
//         )
//         .eq("conversation_id", conv.id)
//         .order("created_at", { ascending: true });

//       // Get latest message
//       const { data: latestMessage } = await supabase
//         .from("messages")
//         .select("id, operator_id, created_at, content")
//         .eq("conversation_id", conv.id)
//         .order("created_at", { ascending: false })
//         .limit(1)
//         .maybeSingle();

//       let operator = null;
//       let operatorTypeValue = null;

//       if (latestMessage?.operator_id) {
//         const { data: opData } = await supabase
//           .from("operator_accounts")
//           .select("id, username, full_name, email, operator_type")
//           .eq("id", latestMessage.operator_id)
//           .single();
//         operator = opData;
//         operatorTypeValue = opData?.operator_type;
//       }

//       conversationsWithDetails.push({
//         id: conv.id,
//         created_at: conv.created_at,
//         last_message_at: latestMessage?.created_at || conv.created_at,
//         last_message_preview:
//           latestMessage?.content?.substring(0, 50) || "No messages",
//         user_profiles: user,
//         fictional_profiles: fictional,
//         operator: operator,
//         operator_type: operatorTypeValue,
//         messages: messages || [],
//       });
//     }

//     console.log(
//       `✅ Found ${totalFiltered} conversations, showing page ${page} of ${totalPages}`,
//     );

//     res.json({
//       conversations: conversationsWithDetails,
//       total: totalFiltered,
//       page: parseInt(page),
//       totalPages: totalPages,
//     });
//   } catch (err) {
//     console.error("Conversations API error:", err);
//     res.status(500).json({ error: err.message });
//   }
// });

// ==========================
// POKER: own flirt history (for dashboard stats)
// ==========================
app.get("/poker/flirt-messages", async (req, res) => {
  try {
    // Enough history for "today", "this month" and "last month"
    const since = new Date();
    since.setDate(since.getDate() - 70);

    const { data, error } = await supabase
      .from("messages")
      .select("id, created_at")
      .eq("operator_id", req.operator.id)
      .eq("is_flirt", true)
      .gte("created_at", since.toISOString());

    if (error) throw error;
    res.json(data || []);
  } catch (err) {
    console.error("Flirt stats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// MANAGER: security alerts (was read directly from Supabase by the app)
// ==========================
app.get("/manager/security-alerts", adminOnly, async (req, res) => {
  try {
    const [flagged, violations] = await Promise.all([
      supabase
        .from("flagged_messages")
        .select(
          `
          *,
          conversations!inner (
            user_profiles!inner (
              display_name,
              email
            ),
            fictional_profiles!inner (
              display_name
            )
          )
        `,
        )
        .eq("reviewed", false)
        .order("detected_at", { ascending: false })
        .limit(50),
      supabase
        .from("operator_violations")
        .select(
          `
          *,
          operator_accounts!inner (
            username,
            full_name,
            email
          )
        `,
        )
        .eq("resolved", false)
        .order("detected_at", { ascending: false })
        .limit(50),
    ]);

    if (flagged.error) throw flagged.error;
    if (violations.error) throw violations.error;

    // The lists show the latest 50; the totals are exact
    const [flaggedTotal, violationsTotal] = await Promise.all([
      countRows(() =>
        supabase
          .from("flagged_messages")
          .select("id", { count: "exact", head: true })
          .eq("reviewed", false),
      ),
      countRows(() =>
        supabase
          .from("operator_violations")
          .select("id", { count: "exact", head: true })
          .eq("resolved", false),
      ),
    ]);

    res.json({
      flagged: flagged.data || [],
      violations: violations.data || [],
      flaggedTotal,
      violationsTotal,
    });
  } catch (err) {
    console.error("Security alerts error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/manager/security-alerts/:type/:id/review", adminOnly, async (req, res) => {
  try {
    const { type, id } = req.params;
    const table =
      type === "flagged"
        ? "flagged_messages"
        : type === "violation"
          ? "operator_violations"
          : null;
    if (!table) return res.status(400).json({ error: "Invalid type" });

    // Flagged messages are listed by `reviewed`, violations by `resolved`
    // (see /manager/security-alerts), so each table gets the field its
    // list filters on; otherwise a resolved violation never disappears.
    const update =
      table === "flagged_messages"
        ? { reviewed: true, reviewed_at: new Date().toISOString() }
        : { resolved: true };

    const { error } = await supabase.from(table).update(update).eq("id", id);

    if (error) throw error;
    res.json({ success: true });
  } catch (err) {
    console.error("Review alert error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// MANAGER: operators' reports about other operators' messages
// ==========================
app.get("/manager/operator-reports", adminOnly, async (req, res) => {
  try {
    const status = req.query.status === "resolved" ? "resolved" : "pending";

    const { data: reports, error, count } = await supabase
      .from("operator_reports")
      .select("*", { count: "exact" })
      .eq("status", status)
      .order("created_at", { ascending: false })
      .limit(100);

    if (error) throw error;

    // Look up both operators' names in one query (never password hashes)
    const ids = [
      ...new Set(
        (reports || []).flatMap((r) => [
          r.reporter_operator_id,
          r.reported_operator_id,
        ]),
      ),
    ];
    const byId = new Map();
    if (ids.length) {
      const { data: operators, error: opError } = await supabase
        .from("operator_accounts")
        .select("id, username, full_name, email")
        .in("id", ids);
      if (opError) throw opError;
      (operators || []).forEach((o) => byId.set(o.id, o));
    }

    res.json({
      reports: (reports || []).map((r) => ({
        ...r,
        reporter: byId.get(r.reporter_operator_id) || null,
        reported: byId.get(r.reported_operator_id) || null,
      })),
      total: count || 0,
    });
  } catch (err) {
    console.error("Operator reports error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.post("/manager/operator-reports/:id/resolve", adminOnly, async (req, res) => {
  try {
    const { error } = await supabase
      .from("operator_reports")
      .update({ status: "resolved", resolved_at: new Date().toISOString() })
      .eq("id", req.params.id);

    if (error) throw error;
    res.json({ success: true });
  } catch (err) {
    console.error("Resolve operator report error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// MANAGER: user blocks (list + unblock)
// ==========================
app.get("/manager/blocked-users", adminOnly, async (req, res) => {
  try {
    // Plain rows + separate profile lookups: no dependence on PostgREST
    // finding a foreign key for an embedded join.
    const blocks = await fetchAllPages(() =>
      supabase
        .from("blocked_profiles")
        .select("id, user_profile_id, blocked_fictional_id, blocked_at")
        .order("blocked_at", { ascending: false })
        .order("id", { ascending: false }),
    );

    const [users, fictionals] = await Promise.all([
      fetchAllByIds(
        blocks.map((b) => b.user_profile_id),
        (chunk) =>
          supabase
            .from("user_profiles")
            .select("id, display_name, email, country")
            .in("id", chunk)
            .order("id"),
      ),
      fetchAllByIds(
        blocks.map((b) => b.blocked_fictional_id),
        (chunk) =>
          supabase
            .from("fictional_profiles")
            .select("id, display_name, country, image_url")
            .in("id", chunk)
            .order("id"),
      ),
    ]);
    const userMap = new Map(users.map((u) => [u.id, u]));
    const fictionalMap = new Map(fictionals.map((f) => [f.id, f]));

    res.json(
      blocks.map((b) => ({
        id: b.id,
        blocked_at: b.blocked_at,
        user_profiles: userMap.get(b.user_profile_id) || null,
        fictional_profiles: fictionalMap.get(b.blocked_fictional_id) || null,
      })),
    );
  } catch (err) {
    console.error("Blocked users error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.delete("/manager/blocked-users/:id", adminOnly, async (req, res) => {
  try {
    const { error } = await supabase
      .from("blocked_profiles")
      .delete()
      .eq("id", req.params.id);

    if (error) throw error;
    res.json({ success: true });
  } catch (err) {
    console.error("Unblock error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.get("/manager/operators", managerOrAdmin, async (req, res) => {
  try {
    const { search = "", operator_type = "all" } = req.query;
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    const from = (page - 1) * limit;
    const to = from + limit - 1;

    let query = supabase
      .from("operator_accounts")
      .select("*", { count: "exact" });

    // Apply search filter (escaped - see orFilterLike)
    const term = orFilterLike(search);
    if (term) {
      query = query.or(
        `username.ilike.${term},email.ilike.${term},full_name.ilike.${term}`,
      );
    }

    // ✅ Apply operator_type filter
    if (operator_type && operator_type !== "all") {
      query = query.eq("operator_type", operator_type);
    }

    // Team-limited managers only see their own operators
    const teamIds = teamOperatorIds(req);
    if (teamIds) {
      if (!teamIds.length) {
        return res.json({ operators: [], total: 0, page, totalPages: 0 });
      }
      query = query.in("id", teamIds);
    }

    const {
      data: operators,
      error,
      count,
    } = await query.order("created_at", { ascending: false }).range(from, to);

    if (error) throw error;

    res.json({
      operators: (operators || []).map(withoutSecrets),
      total: count || 0,
      page,
      totalPages: Math.ceil((count || 0) / limit),
    });
  } catch (err) {
    console.error("Operators error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Create a new operator (from Manager App)
app.post("/manager/operators", managerOrAdmin, async (req, res) => {
  try {
    const { username, email, full_name, password, operator_type, role } =
      req.body;

    if (!username || !password || String(password).length < 8) {
      return res.status(400).json({
        error: "Username and a password of at least 8 characters are required",
      });
    }

    console.log("➕ Creating operator:", {
      username,
      email,
      operator_type,
      role,
    });

    // Hash the password
    const saltRounds = 10;
    const hashedPassword = await bcrypt.hash(password, saltRounds);

    // ✅ Use the operator_type from the request body, not the default
    const { data: operator, error } = await supabase
      .from("operator_accounts")
      .insert({
        username,
        email,
        full_name: full_name || username,
        password_hash: hashedPassword,
        operator_type: operator_type || "regular", // ✅ Use the value from frontend
        role: role || "operator",
        is_active: true,
        created_at: new Date().toISOString(),
      })
      .select()
      .single();

    if (error) {
      console.error("Operator insert error:", error);
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, operator: withoutSecrets(operator) });
  } catch (err) {
    console.error("Create operator error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Get blocked profiles (simplified)
// Get blocked profiles (fixed - same pattern as conversations)
app.get("/manager/blocked-profiles", adminOnly, async (req, res) => {
  try {
    const { country = "all" } = req.query;
    const pageNum = Math.max(1, parseInt(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    const from = (pageNum - 1) * pageSize;
    const to = from + pageSize - 1;

    console.log("🚫 Fetching blocked profiles...", { country, page: pageNum });

    // Country filter (the blocked profile's country) is applied in the
    // database BEFORE paging, so totals and pages stay correct.
    let fictionalChunks = [null];
    if (country && country !== "all") {
      const fictionals = await fetchAllPages(() =>
        supabase
          .from("fictional_profiles")
          .select("id")
          .eq("country", country)
          .order("id"),
      );
      if (fictionals.length === 0) {
        return res.json({ blocks: [], total: 0, page: pageNum, totalPages: 0 });
      }
      fictionalChunks = chunkIds(fictionals.map((f) => f.id));
    }

    const blocksQuery = (options, chunk) => {
      let query = supabase
        .from("blocked_profiles")
        .select("id, user_profile_id, blocked_fictional_id, blocked_at", options);
      if (chunk) query = query.in("blocked_fictional_id", chunk);
      return query
        .order("blocked_at", { ascending: false })
        .order("id", { ascending: false });
    };

    let blocks;
    let total;
    if (fictionalChunks.length === 1) {
      const { data, error, count } = await blocksQuery(
        { count: "exact" },
        fictionalChunks[0],
      ).range(from, to);

      if (error) {
        console.error("Blocked profiles query error:", error);
        return res.status(500).json({ error: error.message });
      }
      blocks = data || [];
      total = count || 0;
    } else {
      // Very many profiles in this country: gather, sort, then page
      const all = [];
      for (const chunk of fictionalChunks) {
        all.push(...(await fetchAllPages(() => blocksQuery(undefined, chunk))));
      }
      all.sort((a, b) =>
        String(b.blocked_at).localeCompare(String(a.blocked_at)),
      );
      total = all.length;
      blocks = all.slice(from, to + 1);
    }

    const totalPages = Math.ceil(total / pageSize);

    if (blocks.length === 0) {
      return res.json({ blocks: [], total, page: pageNum, totalPages });
    }

    // Profiles for this page in two queries (was two queries per row)
    const userIds = [...new Set(blocks.map((b) => b.user_profile_id))];
    const fictionalIds = [...new Set(blocks.map((b) => b.blocked_fictional_id))];
    const [usersRes, fictionalsRes] = await Promise.all([
      supabase.from("user_profiles").select("*").in("id", userIds),
      supabase
        .from("fictional_profiles")
        .select("id, display_name, country, image_url")
        .in("id", fictionalIds),
    ]);
    if (usersRes.error) throw usersRes.error;
    if (fictionalsRes.error) throw fictionalsRes.error;
    const userMap = new Map((usersRes.data || []).map((u) => [u.id, u]));
    const fictionalMap = new Map(
      (fictionalsRes.data || []).map((f) => [f.id, f]),
    );

    const blocksWithDetails = blocks.map((block) => ({
      id: block.id,
      blocked_at: block.blocked_at,
      user_profiles: userMap.get(block.user_profile_id) || {
        display_name: "Unknown User",
        email: "No email",
      },
      fictional_profiles: fictionalMap.get(block.blocked_fictional_id) || {
        display_name: "Unknown Profile",
        country: "N/A",
      },
    }));

    console.log(`✅ Found ${total} blocked profiles`);

    res.json({ blocks: blocksWithDetails, total, page: pageNum, totalPages });
  } catch (err) {
    console.error("Blocked profiles error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.get("/manager/reports", adminOnly, async (req, res) => {
  try {
    const { status = "all", page = 1, limit = 20 } = req.query;

    console.log("📋 Reports request:", { status, page, limit });

    const from = (parseInt(page) - 1) * parseInt(limit);
    const to = from + parseInt(limit) - 1;

    // First, get reports
    let query = supabase
      .from("reports")
      .select("*", { count: "exact" })
      .order("reported_at", { ascending: false })
      .order("id", { ascending: false })
      .range(from, to);

    if (status && status !== "all") {
      query = query.eq("status", status);
    }

    const { data: reports, error, count } = await query;

    if (error) {
      console.error("Reports query error:", error);
      return res.json({
        reports: [],
        total: 0,
        page: parseInt(page),
        totalPages: 0,
      });
    }

    if (!reports || reports.length === 0) {
      return res.json({
        reports: [],
        total: count || 0,
        page: parseInt(page),
        totalPages: Math.ceil((count || 0) / parseInt(limit)),
      });
    }

    console.log("Raw reports data:", JSON.stringify(reports, null, 2));

    // Get unique IDs
    const reporterIds = [
      ...new Set(reports.map((r) => r.reporter_profile_id).filter(Boolean)),
    ];
    const fictionalIds = [
      ...new Set(reports.map((r) => r.reported_fictional_id).filter(Boolean)),
    ];

    console.log("Looking for users with IDs:", reporterIds);
    console.log("Looking for fictionals with IDs:", fictionalIds);

    // Fetch users - try both id and user_id
    let reporterMap = new Map();
    if (reporterIds.length > 0) {
      // First try by id
      const { data: usersById } = await supabase
        .from("user_profiles")
        .select("*")
        .in("id", reporterIds);

      console.log("Users found by id:", usersById);

      usersById?.forEach((u) => reporterMap.set(u.id, u));

      // If not found, try by user_id (auth user id)
      const remainingIds = reporterIds.filter((id) => !reporterMap.has(id));
      if (remainingIds.length > 0) {
        const { data: usersByUserId } = await supabase
          .from("user_profiles")
          .select("*")
          .in("user_id", remainingIds);

        console.log("Users found by user_id:", usersByUserId);
        usersByUserId?.forEach((u) => reporterMap.set(u.user_id, u));
      }
    }

    // Fetch fictional profiles
    let fictionalMap = new Map();
    if (fictionalIds.length > 0) {
      const { data: fictionals } = await supabase
        .from("fictional_profiles")
        .select("*")
        .in("id", fictionalIds);

      console.log("Fictionals found:", fictionals);
      fictionalMap = new Map(fictionals?.map((f) => [f.id, f]) || []);
    }

    // Build response
    const reportsWithNames = reports.map((report) => {
      const reporter = reporterMap.get(report.reporter_profile_id);
      console.log(
        `Report ${report.id}: reporter_id=${report.reporter_profile_id}, found=${!!reporter}`,
      );

      return {
        id: report.id,
        reason: report.reason,
        status: report.status,
        reported_at: report.reported_at,
        reporter_profile: reporter || {
          display_name: "Unknown User",
          email: "Unknown",
          country: "Unknown",
        },
        reported_fictional: fictionalMap.get(report.reported_fictional_id) || {
          display_name: "Unknown Profile",
          country: "Unknown",
        },
      };
    });

    console.log(`✅ Found ${reportsWithNames.length} reports`);

    res.json({
      reports: reportsWithNames,
      total: count || 0,
      page: parseInt(page),
      totalPages: Math.ceil((count || 0) / parseInt(limit)),
    });
  } catch (err) {
    console.error("Reports error:", err);
    res.status(500).json({
      reports: [],
      total: 0,
      page: 1,
      totalPages: 0,
      error: err.message,
    });
  }
});

// Update report status
app.put("/manager/reports/:id/status", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;
    const { status } = req.body;

    console.log("📝 Update report:", { id, status });

    // Only update status (remove reviewed_at if column doesn't exist)
    const { error } = await supabase
      .from("reports")
      .update({
        status: status,
      })
      .eq("id", id);

    if (error) {
      console.error("Update report error:", error);
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true });
  } catch (err) {
    console.error("Update report error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Update operator
app.put("/manager/operators/:id", managerOrAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { username, full_name, email, role, password } = req.body;

    const updateData = { username, full_name, email, role };

    if (password) {
      if (String(password).length < 8) {
        return res
          .status(400)
          .json({ error: "Password must be at least 8 characters" });
      }
      const saltRounds = 10;
      updateData.password_hash = await bcrypt.hash(password, saltRounds);
    }

    const { data, error } = await supabase
      .from("operator_accounts")
      .update(updateData)
      .eq("id", id)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, operator: withoutSecrets(data) });
  } catch (err) {
    console.error("Update operator error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Delete operator
app.delete("/manager/operators/:id", managerOrAdmin, async (req, res) => {
  try {
    const { id } = req.params;

    const { error } = await supabase
      .from("operator_accounts")
      .delete()
      .eq("id", id);

    if (error) throw error;

    res.json({ success: true });
  } catch (err) {
    console.error("Delete operator error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Toggle block operator
app.post(
  "/manager/operators/:id/toggle-block",
  managerOrAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { is_blocked } = req.body;

      const { error } = await supabase
        .from("operator_accounts")
        .update({
          is_blocked,
          blocked_at: is_blocked ? new Date().toISOString() : null,
        })
        .eq("id", id);

      if (error) throw error;

      res.json({ success: true });
    } catch (err) {
      console.error("Toggle block error:", err);
      res.status(500).json({ error: err.message });
    }
  },
);
// Get operator statistics with date filtering
app.get("/manager/operator-stats", async (req, res) => {
  try {
    const { operator_id, startDate, endDate } = req.query;
    if (!operator_id) {
      return res.status(400).json({ error: "Missing operator_id" });
    }
    const statsTeam = teamOperatorIds(req);
    if (statsTeam && !statsTeam.includes(operator_id)) {
      return res.status(403).json({ error: "This operator isn't in your team." });
    }

    let endIso = null;
    if (endDate) {
      const endDateTime = new Date(endDate);
      endDateTime.setHours(23, 59, 59, 999);
      endIso = endDateTime.toISOString();
    }

    const scoped = (query) => {
      query = query
        .eq("sender_type", "fictional")
        .not("operator_id", "is", null)
        .eq("operator_id", operator_id);
      if (startDate) query = query.gte("created_at", startDate);
      if (endIso) query = query.lte("created_at", endIso);
      return query;
    };

    // Period starts (each from "now"; the old code mutated one Date, which
    // made "monthly" start ~37 days back)
    const now = new Date();
    const todayReset = new Date(now);
    if (now.getHours() < 1) {
      todayReset.setDate(todayReset.getDate() - 1);
    }
    todayReset.setHours(1, 0, 0, 0);
    const weekAgo = new Date(now);
    weekAgo.setDate(weekAgo.getDate() - 7);
    const monthAgo = new Date(now);
    monthAgo.setMonth(monthAgo.getMonth() - 1);

    // Exact counts (were data.length of a list capped at 1,000 rows)
    const countSince = (since) =>
      countRows(() => {
        const query = scoped(
          supabase.from("messages").select("id", { count: "exact", head: true }),
        );
        return since ? query.gte("created_at", since.toISOString()) : query;
      });

    const [daily, weekly, monthly, allTime, messages] = await Promise.all([
      countSince(todayReset),
      countSince(weekAgo),
      countSince(monthAgo),
      countSince(null),
      fetchAllPages(() =>
        scoped(
          supabase.from("messages").select(
            `
        id,
        content,
        created_at,
        operator_id,
        conversation_id,
        conversations!inner (
          user_profiles!conversations_user_id_fkey (
            id,
            display_name
          ),
          fictional_profiles!conversations_fictional_profile_id_fkey (
            id,
            display_name
          )
        )
      `,
          ),
        )
          .order("created_at", { ascending: false })
          .order("id", { ascending: false }),
      ),
    ]);

    // Format messages for display
    const formattedMessages = messages.map((msg) => ({
      id: msg.id,
      content: msg.content,
      created_at: msg.created_at,
      user: msg.conversations?.user_profiles,
      fictional: msg.conversations?.fictional_profiles,
    }));

    res.json({
      stats: { daily, weekly, monthly, allTime },
      messages: formattedMessages,
    });
  } catch (err) {
    console.error("Operator stats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Manager login
// The manager app signs in with Supabase Auth directly; this endpoint only
// confirms the bearer token belongs to an active manager (checked by the
// /manager guard) and returns the profile. No passwords pass through here.
app.post("/manager/login", (req, res) => {
  const { id, username, full_name, email, role } = req.manager;
  res.json({ id, username, full_name, email, role });
});

// Get managers list with search
app.get("/manager/managers", adminOnly, async (req, res) => {
  try {
    const { search = "" } = req.query;
    const page = Math.max(1, parseInt(req.query.page) || 1);
    const limit = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    const from = (page - 1) * limit;
    const to = from + limit - 1;

    // ✅ Define query first (never select password columns)
    let query = supabase
      .from("managers")
      .select("*", { count: "exact" });

    // ✅ Apply escaped search filter if search term exists
    const term = orFilterLike(search);
    if (term) {
      query = query.or(
        `username.ilike.${term},email.ilike.${term},full_name.ilike.${term}`,
      );
    }

    const {
      data: managers,
      error,
      count,
    } = await query.order("created_at", { ascending: false }).range(from, to);

    if (error) throw error;

    res.json({
      managers: (managers || []).map(withoutSecrets),
      total: count || 0,
      page,
      totalPages: Math.ceil((count || 0) / limit),
    });
  } catch (err) {
    console.error("Managers error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Create a new manager (using Supabase Auth)
app.post("/manager/managers", adminOnly, async (req, res) => {
  try {
    const { username, email, full_name, password, role } = req.body;

    console.log("➕ Creating manager:", { username, email, role });

    // Validate required fields
    if (!username || !email || !password) {
      return res
        .status(400)
        .json({ error: "Username, email, and password are required" });
    }
    if (String(password).length < 8) {
      return res
        .status(400)
        .json({ error: "Password must be at least 8 characters" });
    }
    if (role && !MANAGER_ROLES.includes(role)) {
      return res.status(400).json({ error: "Invalid role" });
    }
    if (await blockSupervisorChange(req, res, { newRole: role })) return;

    // Check if username already exists in managers table
    const { data: existing, error: checkError } = await supabase
      .from("managers")
      .select("id")
      .eq("username", username)
      .maybeSingle();

    if (existing) {
      return res.status(400).json({ error: "Username already exists" });
    }

    // Step 1: Create user in Supabase Auth
    const { data: authData, error: authError } =
      await supabase.auth.admin.createUser({
        email,
        password,
        email_confirm: true,
        user_metadata: {
          full_name: full_name || username,
          username,
        },
      });

    if (authError) {
      console.error("Auth creation error:", authError);
      return res.status(500).json({ error: authError.message });
    }

    // Step 2: Create manager record (NO password_hash column)
    const { data: manager, error } = await supabase
      .from("managers")
      .insert({
        user_id: authData.user.id, // Link to auth user
        username,
        email,
        full_name: full_name || username,
        role: role || "manager",
        is_active: true,
        created_at: new Date().toISOString(),
      })
      .select()
      .single();

    if (error) {
      console.error("Manager insert error:", error);
      // Rollback - delete the auth user if manager creation fails
      await supabase.auth.admin.deleteUser(authData.user.id);
      return res.status(500).json({ error: error.message });
    }

    res.json({ success: true, manager: withoutSecrets(manager) });
  } catch (err) {
    console.error("Create manager error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Update manager
app.put("/manager/managers/:id", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;
    const { username, full_name, email, role, password } = req.body;

    if (role && !MANAGER_ROLES.includes(role)) {
      return res.status(400).json({ error: "Invalid role" });
    }
    if (id === req.manager.id && role && role !== req.manager.role) {
      return res
        .status(400)
        .json({ error: "You cannot change your own role" });
    }
    if (await blockSupervisorChange(req, res, { targetId: id, newRole: role })) {
      return;
    }
    if (password && String(password).length < 8) {
      return res
        .status(400)
        .json({ error: "Password must be at least 8 characters" });
    }

    const { data: target, error: targetError } = await supabase
      .from("managers")
      .select("user_id")
      .eq("id", id)
      .single();

    if (targetError || !target) {
      return res.status(404).json({ error: "Manager not found" });
    }

    // Managers log in with Supabase Auth: password/email live there
    if (target.user_id && (password || email)) {
      const authUpdate = {};
      if (password) authUpdate.password = password;
      if (email) authUpdate.email = email;
      const { error: authError } = await supabase.auth.admin.updateUserById(
        target.user_id,
        authUpdate,
      );
      if (authError) {
        return res.status(400).json({ error: authError.message });
      }
    }

    const updateData = { username, full_name, email, role };

    const { data, error } = await supabase
      .from("managers")
      .update(updateData)
      .eq("id", id)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, manager: withoutSecrets(data) });
  } catch (err) {
    console.error("Update manager error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Toggle manager active status
app.post("/manager/managers/:id/toggle-active", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;
    const { is_active } = req.body;

    if (id === req.manager.id && !is_active) {
      return res
        .status(400)
        .json({ error: "You cannot deactivate your own account" });
    }
    if (await blockSupervisorChange(req, res, { targetId: id })) return;

    console.log("🔒 Toggle manager active:", { id, is_active });

    const { error } = await supabase
      .from("managers")
      .update({ is_active })
      .eq("id", id);

    if (error) throw error;

    res.json({ success: true });
  } catch (err) {
    console.error("Toggle active error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Toggle operator active status
app.post("/manager/operators/:id/toggle-active", managerOrAdmin, async (req, res) => {
  try {
    const { id } = req.params;
    const { is_active } = req.body;

    console.log("🔒 Toggle operator active:", { id, is_active });

    const { error } = await supabase
      .from("operator_accounts")
      .update({ is_active })
      .eq("id", id);

    if (error) {
      console.error("Update error:", error);
      return res.status(500).json({ error: error.message });
    }

    console.log("✅ Operator updated successfully");
    res.json({ success: true });
  } catch (err) {
    console.error("Toggle active error:", err);
    res.status(500).json({ error: err.message });
  }
});

// Delete manager
app.delete("/manager/managers/:id", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (id === req.manager.id) {
      return res
        .status(400)
        .json({ error: "You cannot delete your own account" });
    }
    if (await blockSupervisorChange(req, res, { targetId: id })) return;

    const { error } = await supabase.from("managers").delete().eq("id", id);

    if (error) throw error;

    res.json({ success: true });
  } catch (err) {
    console.error("Delete manager error:", err);
    res.status(500).json({ error: err.message });
  }
});

app.get("/manager/messages", managerOrAdmin, async (req, res) => {
  try {
    const {
      country = "all",
      startDate = "",
      endDate = "",
      search = "",
      operator_type = "all",
      message_type = "all",
    } = req.query;
    const pageNum = Math.max(1, parseInt(req.query.page) || 1);
    const pageSize = Math.min(100, Math.max(1, parseInt(req.query.limit) || 20));

    console.log("📊 Message Analytics request:", {
      country,
      page: pageNum,
      limit: pageSize,
      startDate,
      endDate,
      search,
      operator_type,
      message_type,
    });

    const from = (pageNum - 1) * pageSize;
    const to = from + pageSize - 1;

    let startIso = null;
    let endIso = null;
    if (startDate) {
      const startDateTime = new Date(startDate);
      startDateTime.setHours(0, 0, 0, 0);
      startIso = startDateTime.toISOString();
    }
    if (endDate) {
      const endDateTime = new Date(endDate);
      endDateTime.setHours(23, 59, 59, 999);
      endIso = endDateTime.toISOString();
    }
    const senderFilter =
      message_type && message_type !== "all"
        ? message_type === "user"
          ? "real_user"
          : "fictional"
        : null;

    // Date + message type filters, applied in the database
    const scoped = (query) => {
      if (startIso) query = query.gte("created_at", startIso);
      if (endIso) query = query.lte("created_at", endIso);
      if (senderFilter) query = query.eq("sender_type", senderFilter);
      return query;
    };
    const newestFirst = (query) =>
      query
        .order("created_at", { ascending: false })
        .order("id", { ascending: false });

    // "Processed today" = operator replies sent today (UTC date)
    const todayStart = new Date();
    todayStart.setUTCHours(0, 0, 0, 0);
    const tomorrowStart = new Date(todayStart);
    tomorrowStart.setUTCDate(tomorrowStart.getUTCDate() + 1);
    const todayKey = todayStart.toISOString().split("T")[0];

    // Every operator (small table) for names and types
    const allOperators = await fetchAllPages(() =>
      supabase
        .from("operator_accounts")
        .select("id, username, full_name, email, operator_type")
        .order("id"),
    );
    const operatorMap = new Map(allOperators.map((o) => [o.id, o]));

    // Latest free (credit_cost 0) operator reply per conversation
    const latestReplierFor = async (conversationIds) => {
      const map = new Map();
      await Promise.all(
        conversationIds.map(async (conversationId) => {
          const { data } = await supabase
            .from("messages")
            .select("operator_id")
            .eq("conversation_id", conversationId)
            .eq("sender_type", "fictional")
            .eq("credit_cost", 0)
            .not("operator_id", "is", null)
            .order("created_at", { ascending: false })
            .limit(1)
            .maybeSingle();
          if (data?.operator_id) map.set(conversationId, data.operator_id);
        }),
      );
      return map;
    };

    const displayOperatorFor = (msg, conversationOperatorMap) => {
      if (msg.operator_id) {
        return { operator: operatorMap.get(msg.operator_id) || null, direct: true };
      }
      if (msg.sender_type === "real_user") {
        const opId = conversationOperatorMap.get(msg.conversation_id);
        return { operator: opId ? operatorMap.get(opId) || null : null, direct: false };
      }
      return { operator: null, direct: false };
    };

    const hasSearch = search && search.trim() !== "";
    const msgTeam = teamOperatorIds(req);
    const msgTeamSet = msgTeam ? new Set(msgTeam) : null;
    const needsInMemoryFilter =
      (operator_type && operator_type !== "all") ||
      (country && country !== "all") ||
      hasSearch ||
      !!msgTeamSet;

    let pageRows; // message rows for this page, newest first
    let total;
    let stats;
    let conversationOperatorMap = new Map();

    if (!needsInMemoryFilter) {
      // ✅ Fast path: DB paging + exact counts
      const { data, error, count } = await newestFirst(
        scoped(supabase.from("messages").select("*", { count: "exact" })),
      ).range(from, to);

      if (error) {
        console.error("Messages error:", error);
        return res.status(500).json({ error: error.message });
      }
      pageRows = data || [];
      total = count || 0;

      const headCount = (extra) =>
        countRows(() =>
          extra(
            scoped(
              supabase
                .from("messages")
                .select("id", { count: "exact", head: true }),
            ),
          ),
        );
      const [userMessages, operatorReplies, processedToday] =
        await Promise.all([
          senderFilter && senderFilter !== "real_user"
            ? 0
            : headCount((q) => q.eq("sender_type", "real_user")),
          senderFilter && senderFilter !== "fictional"
            ? 0
            : headCount((q) => q.eq("sender_type", "fictional")),
          senderFilter && senderFilter !== "fictional"
            ? 0
            : headCount((q) =>
                q
                  .eq("sender_type", "fictional")
                  .gte("created_at", todayStart.toISOString())
                  .lt("created_at", tomorrowStart.toISOString()),
              ),
        ]);
      stats = {
        totalMessages: total,
        userMessages,
        operatorReplies,
        processedToday,
      };
    } else {
      // ✅ Filtered path: scan every matching message (paged 1,000 at a time)
      const scanned = await fetchAllPages(() =>
        newestFirst(
          scoped(
            supabase
              .from("messages")
              .select(
                hasSearch
                  ? "id, created_at, sender_type, operator_id, conversation_id, content"
                  : "id, created_at, sender_type, operator_id, conversation_id",
              ),
          ),
        ),
      );

      const conversationIds = [
        ...new Set(scanned.map((m) => m.conversation_id).filter(Boolean)),
      ];
      const conversations = await fetchAllByIds(conversationIds, (chunk) =>
        supabase
          .from("conversations")
          .select("id, user_id, fictional_profile_id")
          .in("id", chunk)
          .order("id"),
      );
      const conversationUserMap = new Map(conversations.map((c) => [c.id, c]));

      const userMap = new Map();
      const fictionalMap = new Map();
      if ((country && country !== "all") || hasSearch) {
        const users = await fetchAllByIds(
          conversations.map((c) => c.user_id),
          (chunk) =>
            supabase
              .from("user_profiles")
              .select("id, display_name, email, country")
              .in("id", chunk)
              .order("id"),
        );
        users.forEach((u) => userMap.set(u.id, u));
        const fictionals = await fetchAllByIds(
          conversations.map((c) => c.fictional_profile_id),
          (chunk) =>
            supabase
              .from("fictional_profiles")
              .select("id, display_name, country")
              .in("id", chunk)
              .order("id"),
        );
        fictionals.forEach((f) => fictionalMap.set(f.id, f));
      }

      if ((operator_type && operator_type !== "all") || msgTeamSet) {
        // Needed for every conversation that has user messages
        const userConvIds = [
          ...new Set(
            scanned
              .filter((m) => m.sender_type === "real_user" && !m.operator_id)
              .map((m) => m.conversation_id)
              .filter(Boolean),
          ),
        ];
        const replies = await fetchAllByIds(userConvIds, (chunk) =>
          supabase
            .from("messages")
            .select("id, conversation_id, operator_id")
            .in("conversation_id", chunk)
            .eq("sender_type", "fictional")
            .eq("credit_cost", 0)
            .not("operator_id", "is", null)
            .order("created_at", { ascending: false })
            .order("id", { ascending: false }),
        );
        replies.forEach((r) => {
          if (!conversationOperatorMap.has(r.conversation_id)) {
            conversationOperatorMap.set(r.conversation_id, r.operator_id);
          }
        });
      }

      let filtered = scanned;

      // Team-limited managers: messages handled by their team
      if (msgTeamSet) {
        filtered = filtered.filter((msg) =>
          msgTeamSet.has(
            displayOperatorFor(msg, conversationOperatorMap).operator?.id,
          ),
        );
      }

      if (operator_type && operator_type !== "all") {
        filtered = filtered.filter(
          (msg) =>
            displayOperatorFor(msg, conversationOperatorMap).operator
              ?.operator_type === operator_type,
        );
      }

      const profilesOf = (msg) => {
        const conv = conversationUserMap.get(msg.conversation_id);
        return {
          user: conv ? userMap.get(conv.user_id) : null,
          fictional: conv ? fictionalMap.get(conv.fictional_profile_id) : null,
        };
      };

      if (country && country !== "all") {
        filtered = filtered.filter((msg) => {
          const { user, fictional } = profilesOf(msg);
          return user?.country === country || fictional?.country === country;
        });
      }

      if (hasSearch) {
        const searchLower = search.toLowerCase();
        filtered = filtered.filter((msg) => {
          const { user, fictional } = profilesOf(msg);
          return (
            user?.display_name?.toLowerCase().includes(searchLower) ||
            user?.email?.toLowerCase().includes(searchLower) ||
            fictional?.display_name?.toLowerCase().includes(searchLower) ||
            msg.content?.toLowerCase().includes(searchLower)
          );
        });
      }

      total = filtered.length;
      stats = {
        totalMessages: total,
        userMessages: filtered.filter((m) => m.sender_type === "real_user")
          .length,
        operatorReplies: filtered.filter((m) => m.sender_type === "fictional")
          .length,
        processedToday: filtered.filter(
          (m) =>
            m.created_at?.split("T")[0] === todayKey &&
            m.sender_type === "fictional",
        ).length,
      };

      // Full rows for the page only
      const pageIds = filtered.slice(from, to + 1).map((m) => m.id);
      if (pageIds.length > 0) {
        const { data, error } = await supabase
          .from("messages")
          .select("*")
          .in("id", pageIds);
        if (error) throw error;
        const byId = new Map((data || []).map((m) => [m.id, m]));
        pageRows = pageIds.map((id) => byId.get(id)).filter(Boolean);
      } else {
        pageRows = [];
      }
    }

    // ---- Enrich only the rows on this page ----
    const pageConvIds = [
      ...new Set(pageRows.map((m) => m.conversation_id).filter(Boolean)),
    ];
    const convMap = new Map();
    const userMap = new Map();
    const fictionalMap = new Map();
    if (pageConvIds.length > 0) {
      const { data: convs } = await supabase
        .from("conversations")
        .select("id, user_id, fictional_profile_id")
        .in("id", pageConvIds);
      (convs || []).forEach((c) => convMap.set(c.id, c));

      const userIds = [...new Set((convs || []).map((c) => c.user_id).filter(Boolean))];
      const fictionalIds = [
        ...new Set((convs || []).map((c) => c.fictional_profile_id).filter(Boolean)),
      ];
      const [usersRes, fictionalsRes] = await Promise.all([
        userIds.length
          ? supabase.from("user_profiles").select("*").in("id", userIds)
          : { data: [] },
        fictionalIds.length
          ? supabase.from("fictional_profiles").select("*").in("id", fictionalIds)
          : { data: [] },
      ]);
      (usersRes.data || []).forEach((u) => userMap.set(u.id, u));
      (fictionalsRes.data || []).forEach((f) => fictionalMap.set(f.id, f));
    }

    // Replier for user messages on this page (if not already known)
    const missingConvIds = [
      ...new Set(
        pageRows
          .filter(
            (m) =>
              m.sender_type === "real_user" &&
              !m.operator_id &&
              !conversationOperatorMap.has(m.conversation_id),
          )
          .map((m) => m.conversation_id)
          .filter(Boolean),
      ),
    ];
    if (missingConvIds.length > 0) {
      const extra = await latestReplierFor(missingConvIds);
      extra.forEach((opId, convId) => conversationOperatorMap.set(convId, opId));
    }

    // Today's processed count per operator shown on this page (exact)
    const todayReset = new Date();
    todayReset.setHours(1, 0, 0, 0);
    const resetTimeUTC = todayReset.toISOString();
    const shownOperators = new Map();
    for (const msg of pageRows) {
      const { operator } = displayOperatorFor(msg, conversationOperatorMap);
      if (operator) shownOperators.set(operator.id, 0);
    }
    await Promise.all(
      [...shownOperators.keys()].map(async (operatorId) => {
        shownOperators.set(
          operatorId,
          await countRows(() =>
            supabase
              .from("messages")
              .select("id", { count: "exact", head: true })
              .eq("operator_id", operatorId)
              .eq("sender_type", "fictional")
              .eq("credit_cost", 0)
              .gte("created_at", resetTimeUTC),
          ),
        );
      }),
    );

    const paginatedMessages = pageRows.map((msg) => {
      const conv = convMap.get(msg.conversation_id);
      const { operator, direct } = displayOperatorFor(
        msg,
        conversationOperatorMap,
      );
      return {
        id: msg.id,
        content: msg.content,
        image_url: msg.image_url || null,
        created_at: msg.created_at,
        sender_type: msg.sender_type,
        operator_id: msg.operator_id,
        conversation_id: msg.conversation_id,
        user: conv ? userMap.get(conv.user_id) || null : null,
        fictional: conv ? fictionalMap.get(conv.fictional_profile_id) || null : null,
        operator,
        is_direct_operator: direct,
        processed_today: operator ? shownOperators.get(operator.id) || 0 : 0,
        operator_type: operator?.operator_type || null,
      };
    });

    console.log(
      `✅ Total: ${total}, Showing page ${pageNum}: ${paginatedMessages.length} messages`,
    );

    res.json({
      messages: paginatedMessages,
      total,
      page: pageNum,
      totalPages: Math.ceil(total / pageSize),
      stats,
    });
  } catch (err) {
    console.error("Message Analytics error:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// QUEUE DASHBOARD STATS
// ==========================

// Get queue statistics for the manager dashboard
app.get("/manager/queue-stats", adminOnly, async (req, res) => {
  try {
    const now = new Date().toISOString();
    const staleThreshold = new Date();
    staleThreshold.setMinutes(staleThreshold.getMinutes() - 2);

    // 1. Get pending messages count (unique conversations waiting)
    const { count: pendingConversations, error: pendingError } = await supabase
      .from("message_queue")
      .select("conversation_id", { count: "exact", head: true })
      .eq("status", "pending")
      .eq("conversation_assigned", false);

    if (pendingError) throw pendingError;

    // 2. Get assigned messages count
    const { count: assignedMessages, error: assignedError } = await supabase
      .from("message_queue")
      .select("id", { count: "exact", head: true })
      .eq("status", "assigned")
      .gte("expires_at", now);

    if (assignedError) throw assignedError;

    // 3. ✅ FIXED: Get UNIQUE active operators (not sessions)
    const activeSessions = await fetchAllPages(() =>
      supabase
        .from("operator_sessions")
        .select("operator_id")
        .eq("status", "online")
        .gte("last_heartbeat", staleThreshold.toISOString())
        .order("operator_id"),
    );

    // Count unique operators (not sessions)
    const uniqueOperators = new Set();
    activeSessions?.forEach((session) => {
      if (session.operator_id) {
        uniqueOperators.add(session.operator_id);
      }
    });
    const activeOperators = uniqueOperators.size;

    // 4. Get pending messages by country
    // Paged: more than 1,000 pending rows used to be silently dropped
    const pendingByCountry = await fetchAllPages(() =>
      supabase
        .from("message_queue")
        .select(
          `
        id,
        conversation_id,
        conversations!inner (
          user_profiles!conversations_user_id_fkey (
            country
          )
        )
      `,
        )
        .eq("status", "pending")
        .eq("conversation_assigned", false)
        .order("id"),
    );

    // Count pending messages by country
    const countryCounts = {};
    pendingByCountry?.forEach((item) => {
      const country = item.conversations?.user_profiles?.country || "Unknown";
      countryCounts[country] = (countryCounts[country] || 0) + 1;
    });

    // Format country data for display
    const countries = Object.keys(countryCounts).map((code) => ({
      code: code,
      count: countryCounts[code],
    }));

    // 5. Get total operators (for reference)
    const { count: totalOperators, error: totalError } = await supabase
      .from("operator_accounts")
      .select("id", { count: "exact", head: true })
      .eq("is_active", true);

    if (totalError) throw totalError;

    // 6. Get recent queue items (last 5 for activity feed)
    const { data: recentActivity, error: recentError } = await supabase
      .from("message_queue")
      .select(
        `
        id,
        status,
        created_at,
        assigned_operator_id,
        conversations!inner (
          user_profiles!conversations_user_id_fkey (
            display_name,
            country
          )
        )
      `,
      )
      .order("created_at", { ascending: false })
      .limit(5);

    if (recentError) throw recentError;

    // Format recent activity
    const activity =
      recentActivity?.map((item) => ({
        id: item.id,
        status: item.status,
        created_at: item.created_at,
        user_name: item.conversations?.user_profiles?.display_name || "Unknown",
        country: item.conversations?.user_profiles?.country || "Unknown",
        assigned_operator_id: item.assigned_operator_id,
      })) || [];

    res.json({
      success: true,
      stats: {
        pendingConversations: pendingConversations || 0,
        assignedMessages: assignedMessages || 0,
        activeOperators: activeOperators || 0, // ✅ Now counting unique operators
        totalOperators: totalOperators || 0,
        countries: countries,
        recentActivity: activity,
        threshold: 15,
        updatedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    console.error("❌ Queue stats error:", err);
    res.status(500).json({ error: err.message });
  }
});

// =============================================
// OUTREACH OPERATOR ROUTES
// =============================================

// ✅ Middleware to verify outreach operator
const verifyOutreachOperator = (req, res, next) => {
  // req.operator was set from the verified token by the /operator guard
  if (!req.operator) {
    return res.status(401).json({ error: "Not authenticated" });
  }
  if (req.operator.operator_type !== "outreach") {
    return res
      .status(403)
      .json({ error: "Not authorized - Outreach operators only" });
  }
  next();
};

// =============================================
// 1️⃣ SEARCH USERS
// =============================================
app.get("/operator/search-users", verifyOutreachOperator, async (req, res) => {
  try {
    const { query } = req.query;

    if (!query || query.length < 2) {
      return res.json({ users: [] });
    }

    const searchQuery = orFilterLike(query);
    if (!searchQuery) {
      return res.json({ users: [] });
    }

    const { data: users, error } = await supabase
      .from("user_profiles")
      .select(
        `
        id,
        display_name,
        age,
        gender,
        city,
        state,
        country,
        interests,
        relationship_goals,
        date_of_birth
      `,
      )
      .or(`display_name.ilike.${searchQuery},state.ilike.${searchQuery}`)
      .limit(20);

    if (error) throw error;

    res.json({ users: users || [] });
  } catch (err) {
    console.error("Search users error:", err);
    res.status(500).json({ error: err.message });
  }
});

// =============================================
// 2️⃣ GET SUGGESTED FICTIONAL PROFILES
// =============================================
app.get(
  "/operator/suggested-fictionals",
  verifyOutreachOperator,
  async (req, res) => {
    try {
      const { user_id } = req.query;

      if (!user_id) {
        return res.status(400).json({ error: "Missing user_id" });
      }

      // Get user details
      const { data: user, error: userError } = await supabase
        .from("user_profiles")
        .select("*")
        .eq("id", user_id)
        .single();

      if (userError) throw userError;

      // All active profiles in the member's country (paged past 1,000 rows)
      const candidates = [];
      if (user.country) {
        for (let from = 0; ; from += 1000) {
          const { data, error } = await supabase
            .from("fictional_profiles")
            .select("*")
            .eq("is_deleted", false)
            .eq("country", user.country)
            .order("id", { ascending: true })
            .range(from, from + 999);
          if (error) throw error;
          candidates.push(...(data || []));
          if (!data || data.length < 1000) break;
        }
      }

      // Profiles that already have a conversation with this member
      const { data: convs } = await supabase
        .from("conversations")
        .select("fictional_profile_id")
        .eq("user_id", user.id);
      const chattingIds = new Set(
        (convs || []).map((c) => c.fictional_profile_id),
      );

      // Rank by closeness: same city > same state > neighbouring state >
      // rest of country; within each, similar age first and profiles that
      // aren't already chatting with this member first. Shuffled within a
      // rank so suggestions stay varied.
      const geo = await loadPokerGeo();
      const userState = normText(user.state);
      const userCity = normText(user.city);
      const nearbyStates = geo.neighbors.get(userState) || new Set();
      const LEVEL_RANK = { city: 0, state: 1, nearby: 2, country: 3 };

      const ranked = candidates.map((p) => {
        const pState = normText(p.state);
        const match_level =
          userState && pState === userState
            ? userCity && normText(p.city) === userCity
              ? "city"
              : "state"
            : nearbyStates.has(pState)
              ? "nearby"
              : "country";
        const ageClose =
          !user.age || !p.age || Math.abs(Number(p.age) - Number(user.age)) <= 5;
        const already_chatting = chattingIds.has(p.id);
        const rank =
          LEVEL_RANK[match_level] * 4 +
          (ageClose ? 0 : 2) +
          (already_chatting ? 1 : 0);
        return { ...p, match_level, already_chatting, _rank: rank, _r: Math.random() };
      });

      ranked.sort((a, b) => a._rank - b._rank || a._r - b._r);

      const results = ranked.slice(0, 20).map(({ _rank, _r, ...p }) => p);

      res.json({
        suggested_profiles: results,
        matched_criteria: {
          state: user.state || "any",
          city: user.city || "any",
          age_range: user.age ? `${user.age - 5} - ${user.age + 5}` : "any",
        },
      });
    } catch (err) {
      console.error("Suggested profiles error:", err);
      res.status(500).json({ error: err.message });
    }
  },
);

// =============================================
// 3️⃣ SEARCH FICTIONAL PROFILES BY NAME
// =============================================
app.get(
  "/operator/search-fictionals",
  verifyOutreachOperator,
  async (req, res) => {
    try {
      const { query } = req.query;

      if (!query || query.length < 2) {
        return res.json({ profiles: [] });
      }

      const searchQuery = orFilterLike(query);
      if (!searchQuery) {
        return res.json({ profiles: [] });
      }

      const { data: profiles, error } = await supabase
        .from("fictional_profiles")
        .select("*")
        .eq("is_deleted", false)
        .or(`display_name.ilike.${searchQuery},name.ilike.${searchQuery}`)
        .limit(20);

      if (error) throw error;

      res.json({ profiles: profiles || [] });
    } catch (err) {
      console.error("Search fictional profiles error:", err);
      res.status(500).json({ error: err.message });
    }
  },
);

// =============================================
// 4️⃣ SEND MANUAL FLIRT
// =============================================
app.post(
  "/operator/send-manual-flirt",
  verifyOutreachOperator,
  async (req, res) => {
    try {
      const {
        user_id,
        fictional_profile_id,
        content,
        operator_id,
        send_email,
      } = req.body;

      if (!user_id || !fictional_profile_id || !content || !operator_id) {
        return res.status(400).json({ error: "Missing required fields" });
      }

      if (content.length < 20) {
        return res
          .status(400)
          .json({ error: "Message must be at least 20 characters" });
      }

      const pausedOutreach = await pausedReply("outreach", {});
      if (pausedOutreach) {
        return res.status(423).json({ error: pausedOutreach.message, paused: true });
      }

      // Check daily limit (20 per day)
      const today = new Date().toISOString().split("T")[0];
      const { data: dailyCount, error: countError } = await supabase
        .from("outreach_daily_limits")
        .select("count")
        .eq("operator_id", operator_id)
        .eq("date", today)
        .maybeSingle();

      if (dailyCount && dailyCount.count >= 100) {
        return res.status(429).json({
          error:
            "Daily limit reached (100 messages per day). Please try again tomorrow.",
        });
      }

      // Check if conversation exists
      let conversationId;
      const { data: existingConv } = await supabase
        .from("conversations")
        .select("id")
        .eq("user_id", user_id)
        .eq("fictional_profile_id", fictional_profile_id)
        .maybeSingle();

      let isNewConversation = false;

      if (existingConv) {
        conversationId = existingConv.id;
      } else {
        // Create new conversation
        const { data: newConv, error: convError } = await supabase
          .from("conversations")
          .insert({
            user_id: user_id,
            fictional_profile_id: fictional_profile_id,
            started_by_flirt: true,
          })
          .select()
          .single();

        if (convError) throw convError;
        conversationId = newConv.id;
        isNewConversation = true;
      }

      // Insert flirt message
      const { data: message, error: msgError } = await supabase
        .from("messages")
        .insert({
          conversation_id: conversationId,
          sender_type: "fictional",
          sender_fictional_id: fictional_profile_id,
          content: content,
          direction: "fictional_to_user",
          credit_cost: 0,
          operator_id: operator_id,
          is_flirt: true,
        })
        .select()
        .single();

      if (msgError) throw msgError;

      // Update conversation last message
      await supabase
        .from("conversations")
        .update({
          last_message_at: message.created_at,
          last_message_sender_id: fictional_profile_id,
          last_message_preview: content.substring(0, 50),
        })
        .eq("id", conversationId);

      // Record in outreach history
      await supabase.from("outreach_history").insert({
        operator_id: operator_id,
        user_id: user_id,
        fictional_profile_id: fictional_profile_id,
        message_content: content,
        email_sent: send_email || false,
      });

      // Update daily limit
      if (dailyCount) {
        await supabase
          .from("outreach_daily_limits")
          .update({ count: dailyCount.count + 1 })
          .eq("operator_id", operator_id)
          .eq("date", today);
      } else {
        await supabase.from("outreach_daily_limits").insert({
          operator_id: operator_id,
          date: today,
          count: 1,
        });
      }

      // Send email notification if checked
      if (send_email) {
        try {
          const { data: userProfile } = await supabase
            .from("user_profiles")
            .select("*")
            .eq("id", user_id)
            .single();

          if (userProfile?.user_id && wantsEmail(userProfile, "messages")) {
            const {
              data: { user },
              error: authError,
            } = await supabase.auth.admin.getUserById(userProfile.user_id);

            if (!authError && user?.email) {
              const { data: fictionalProfile } = await supabase
                .from("fictional_profiles")
                .select("display_name, age, city, country, image_url")
                .eq("id", fictional_profile_id)
                .single();

              await sendNewMessageEmail({
                to: user.email,
                senderName: fictionalProfile?.display_name || "Someone",
                senderAge: fictionalProfile?.age,
                senderLocation: [
                  fictionalProfile?.city,
                  fictionalProfile?.country,
                ]
                  .filter(Boolean)
                  .join(", "),
                senderPhoto: fictionalProfile?.image_url,
                preview: content,
                unsubscribeUrl: unsubscribeUrl(user_id, "messages"),
              });
              console.log("📧 Email notification sent to", user.email);
            }
          }
        } catch (emailErr) {
          console.error("Email notification failed:", emailErr);
        }
      }

      res.json({
        success: true,
        conversationId: conversationId,
        messageId: message.id,
        is_new_conversation: isNewConversation,
        remaining_daily: 99 - (dailyCount?.count || 0),
      });
    } catch (err) {
      console.error("Send manual flirt error:", err);
      res.status(500).json({ error: err.message });
    }
  },
);

// =============================================
// 5️⃣ GET OUTREACH HISTORY
// =============================================
app.get(
  "/operator/outreach-history",
  verifyOutreachOperator,
  async (req, res) => {
    try {
      const operatorId = req.operatorId;

      const { data, error } = await supabase
        .from("outreach_history")
        .select(
          `
        id,
        sent_at,
        email_sent,
        user_profiles!user_id (
          id,
          display_name,
          city,
          state,
          country
        ),
        fictional_profiles!fictional_profile_id (
          id,
          display_name,
          image_url
        )
      `,
        )
        .eq("operator_id", operatorId)
        .order("sent_at", { ascending: false })
        .limit(50);

      if (error) throw error;

      // Calculate days ago
      const now = new Date();
      const history =
        data?.map((item) => {
          const sentDate = new Date(item.sent_at);
          const daysAgo = Math.floor((now - sentDate) / (1000 * 60 * 60 * 24));
          return {
            ...item,
            days_ago: daysAgo,
            is_old: daysAgo >= 5,
          };
        }) || [];

      res.json({ history });
    } catch (err) {
      console.error("Outreach history error:", err);
      res.status(500).json({ error: err.message });
    }
  },
);

// =============================================
// CITY MANAGEMENT API ENDPOINTS
// =============================================

// ✅ Get all states for a country
app.get("/admin/states", async (req, res) => {
  try {
    const { country_code } = req.query;

    if (!country_code) {
      return res.status(400).json({ error: "country_code is required" });
    }

    // Get all states for the country
    const { data, error } = await supabase
      .from("states")
      .select(
        `
        id,
        state_name,
        country_code
      `,
      )
      .eq("country_code", country_code)
      .order("state_name");

    if (error) {
      console.error("Supabase error:", error);
      return res.status(500).json({ error: error.message });
    }

    if (!data || data.length === 0) {
      return res.json({ states: [] });
    }

    // Get city count for each state
    const statesWithCount = await Promise.all(
      data.map(async (state) => {
        try {
          const { count, error: countError } = await supabase
            .from("cities")
            .select("id", { count: "exact", head: true })
            .eq("state_id", state.id);

          return {
            ...state,
            city_count: count || 0,
          };
        } catch (countErr) {
          console.error(
            `Error counting cities for state ${state.id}:`,
            countErr,
          );
          return {
            ...state,
            city_count: 0,
          };
        }
      }),
    );

    res.json({ states: statesWithCount });
  } catch (err) {
    console.error("Error fetching states:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Get cities for a specific state
app.get("/admin/cities", async (req, res) => {
  try {
    const { state_id } = req.query;

    if (!state_id) {
      return res.status(400).json({ error: "state_id is required" });
    }

    const { data, error } = await supabase
      .from("cities")
      .select("*")
      .eq("state_id", state_id)
      .order("city_name");

    if (error) throw error;

    res.json({ cities: data || [] });
  } catch (err) {
    console.error("Error fetching cities:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Add a new city
app.post("/admin/cities", async (req, res) => {
  try {
    const { state_id, city_name, latitude, longitude } = req.body;

    if (!state_id || !city_name) {
      return res
        .status(400)
        .json({ error: "state_id and city_name are required" });
    }

    // Check if city already exists
    const { data: existing } = await supabase
      .from("cities")
      .select("id")
      .eq("state_id", state_id)
      .ilike("city_name", city_name)
      .maybeSingle();

    if (existing) {
      return res
        .status(400)
        .json({ error: "City already exists in this state" });
    }

    const { data, error } = await supabase
      .from("cities")
      .insert({
        state_id,
        city_name: city_name.trim(),
        latitude: latitude ? parseFloat(latitude) : null,
        longitude: longitude ? parseFloat(longitude) : null,
      })
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, city: data });
  } catch (err) {
    console.error("Error adding city:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Add multiple cities at once (bulk)
app.post("/admin/cities/bulk", async (req, res) => {
  try {
    const { state_id, cities } = req.body;

    if (!state_id || !cities || !Array.isArray(cities) || cities.length === 0) {
      return res
        .status(400)
        .json({ error: "state_id and cities array are required" });
    }

    const citiesToInsert = cities.map((city) => ({
      state_id,
      city_name: city.city_name.trim(),
      latitude: city.latitude ? parseFloat(city.latitude) : null,
      longitude: city.longitude ? parseFloat(city.longitude) : null,
    }));

    const { data, error } = await supabase
      .from("cities")
      .insert(citiesToInsert)
      .select();

    if (error) throw error;

    res.json({
      success: true,
      added: data.length,
      cities: data,
    });
  } catch (err) {
    console.error("Error bulk adding cities:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Update a city
app.put("/admin/cities/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const { city_name, latitude, longitude } = req.body;

    if (!city_name) {
      return res.status(400).json({ error: "city_name is required" });
    }

    const { data, error } = await supabase
      .from("cities")
      .update({
        city_name: city_name.trim(),
        latitude: latitude ? parseFloat(latitude) : null,
        longitude: longitude ? parseFloat(longitude) : null,
        updated_at: new Date().toISOString(),
      })
      .eq("id", id)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, city: data });
  } catch (err) {
    console.error("Error updating city:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Delete a city
app.delete("/admin/cities/:id", async (req, res) => {
  try {
    const { id } = req.params;

    const { error } = await supabase.from("cities").delete().eq("id", id);

    if (error) throw error;

    res.json({ success: true });
  } catch (err) {
    console.error("Error deleting city:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Add a new state
app.post("/admin/states", async (req, res) => {
  try {
    const { country_code, state_name } = req.body;

    if (!country_code || !state_name) {
      return res
        .status(400)
        .json({ error: "country_code and state_name are required" });
    }

    // Check if state already exists
    const { data: existing } = await supabase
      .from("states")
      .select("id")
      .eq("country_code", country_code)
      .ilike("state_name", state_name)
      .maybeSingle();

    if (existing) {
      return res
        .status(400)
        .json({ error: "State already exists in this country" });
    }

    // ✅ Insert without created_at (let DB handle default if exists)
    const { data, error } = await supabase
      .from("states")
      .insert({
        country_code,
        state_name: state_name.trim(),
      })
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, state: data });
  } catch (err) {
    console.error("Error adding state:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Update a state
app.put("/admin/states/:id", async (req, res) => {
  try {
    const { id } = req.params;
    const { state_name } = req.body;

    if (!state_name) {
      return res.status(400).json({ error: "state_name is required" });
    }

    const { data, error } = await supabase
      .from("states")
      .update({
        state_name: state_name.trim(),
        updated_at: new Date().toISOString(),
      })
      .eq("id", id)
      .select()
      .single();

    if (error) throw error;

    res.json({ success: true, state: data });
  } catch (err) {
    console.error("Error updating state:", err);
    res.status(500).json({ error: err.message });
  }
});

// ✅ Delete a state (and all its cities)
app.delete("/admin/states/:id", async (req, res) => {
  try {
    const { id } = req.params;

    // First, delete all cities in this state
    await supabase.from("cities").delete().eq("state_id", id);

    // Then delete the state
    const { error } = await supabase.from("states").delete().eq("id", id);

    if (error) throw error;

    res.json({ success: true });
  } catch (err) {
    console.error("Error deleting state:", err);
    res.status(500).json({ error: err.message });
  }
});

// ==========================
// PROFILE STUDIO (creators submit, supervisors approve)
// ==========================
app.use(createProfileStudioRouter({ supabase, rateLimit, requireRole }));

// ==========================
// OWNER DASHBOARD (owner role only)
// ==========================
app.use(createOwnerRouter({ supabase }));
app.use(createPresenceRouter({ supabase }));

// ==========================
// SUPERVISORS: queue pause, manager view limits, staff chat
// ==========================
app.use(
  createSupervisorRouter({
    supabase,
    requireRole,
    rateLimit,
    data: supervisorData,
  }),
);

// ==========================
// PROFILES LIKING MEMBERS (+ member heartbeat for "on the site")
// ==========================
app.use(
  createProfileLikesRouter({
    supabase,
    rateLimit,
    verifySupabaseUser,
    getBearerToken,
  }),
);

// ==========================
// MEMBER EMAIL SETTINGS + UNSUBSCRIBE
// ==========================
app.use(
  createEmailPrefsRouter({ supabase, verifySupabaseUser, getBearerToken }),
);

// ==========================
// CREDIT PURCHASE ROUTES (Paystack / Flutterwave)
// ==========================
// PAYMENT_PROVIDER picks which gateway new checkouts use; the site asks here.
app.get("/payments/checkout/provider", (_req, res) => {
  res.json({ provider: getActiveProvider() });
});

// 20 checkout starts per 10 minutes per IP (shared by both gateways)
const checkoutLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 20,
  key: (req) => `checkout-init|${req.ip}`,
});

app.use(
  "/payments/paystack",
  createPaystackRouter({
    supabase,
    verifySupabaseUser,
    getBearerToken,
    initializeLimiter: checkoutLimiter,
  }),
);

app.use(
  "/payments/flutterwave",
  createFlutterwaveRouter({
    supabase,
    verifySupabaseUser,
    getBearerToken,
    initializeLimiter: checkoutLimiter,
  }),
);


// ==========================
// START SERVER (LAST)
// ==========================
const PORT = process.env.PORT || 4000;

// ==========================
// GLOBAL CLEANUP - Run every minute
// ==========================
const cleanupExpiredAssignments = async () => {
  try {
    // Clean up expired message_queue assignments
    const { data: expiredMessages, error: msgError } = await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false,
      })
      .eq("status", "assigned")
      .lt("expires_at", new Date().toISOString())
      .select();

    if (expiredMessages?.length > 0) {
      console.log(
        `🧹 Cleaned up ${expiredMessages.length} expired message assignments`,
      );

      // 🔥 CRITICAL FIX: Clear conversation ownership for expired messages
      const conversationIds = expiredMessages
        .map((m) => m.conversation_id)
        .filter(Boolean);

      if (conversationIds.length > 0) {
        const { error: convError } = await supabase
          .from("conversations")
          .update({
            active_operator_id: null,
            active_operator_device: null,
            active_operator_at: null,
          })
          .in("id", conversationIds);

        if (convError) {
          console.error(
            "❌ Failed to clear conversation ownership for expired messages:",
            convError,
          );
        } else {
          console.log(
            `✅ Cleared ownership for ${conversationIds.length} expired conversations`,
          );
        }
      }
    }

    // Clean up expired poke_queue assignments
    const { data: expiredPokes, error: pokeError } = await supabase
      .from("poke_queue")
      .update({
        status: "pending",
        assigned_poker_id: null,
        assigned_at: null,
        expires_at: null,
      })
      .eq("status", "assigned")
      .lt("expires_at", new Date().toISOString())
      .select();

    if (expiredPokes?.length > 0) {
      console.log(
        `🧹 Cleaned up ${expiredPokes.length} expired poke assignments`,
      );
    }

    // Clean up expired stopped_queue assignments
    const { data: expiredStopped, error: stoppedError } = await supabase
      .from("stopped_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
      })
      .eq("status", "assigned")
      .lt("expires_at", new Date().toISOString())
      .select();

    if (expiredStopped?.length > 0) {
      console.log(
        `🧹 Cleaned up ${expiredStopped.length} expired stopped assignments`,
      );

      // Clear conversation ownership for stopped conversations too
      const conversationIds = expiredStopped
        .map((m) => m.conversation_id)
        .filter(Boolean);

      if (conversationIds.length > 0) {
        await supabase
          .from("conversations")
          .update({
            active_operator_id: null,
            active_operator_device: null,
            active_operator_at: null,
          })
          .in("id", conversationIds);
      }
    }

    // Clean up orphaned records (assigned but no operator_id)
    const { data: orphanedMessages, error: orphanError } = await supabase
      .from("message_queue")
      .update({
        status: "pending",
        assigned_operator_id: null,
        assigned_at: null,
        expires_at: null,
        conversation_assigned: false,
      })
      .eq("status", "assigned")
      .is("assigned_operator_id", null)
      .select();

    if (orphanedMessages?.length > 0) {
      console.log(
        `🧹 Cleaned up ${orphanedMessages.length} orphaned message assignments`,
      );

      // Also clear conversation ownership for orphaned messages
      const convIds = orphanedMessages
        .map((m) => m.conversation_id)
        .filter(Boolean);
      if (convIds.length > 0) {
        await supabase
          .from("conversations")
          .update({
            active_operator_id: null,
            active_operator_device: null,
            active_operator_at: null,
          })
          .in("id", convIds);
      }
    }
  } catch (err) {
    console.error("Cleanup error:", err);
  }
};

// Run cleanup every minute
setInterval(cleanupExpiredAssignments, 60 * 1000);

// ==========================
// HEARTBEAT MONITORING
// ==========================

// (Duplicate /operator/heartbeat removed - the earlier definition is the
// one Express always used.)

// Heartbeat cleanup - runs every 2 minutes to check for stale operators
const cleanupStaleOperators = async () => {
  try {
    const staleThreshold = new Date();
    staleThreshold.setMinutes(staleThreshold.getMinutes() - 2); // 2 minutes without heartbeat

    // Find stale sessions
    const { data: staleSessions, error: sessionError } = await supabase
      .from("operator_sessions")
      .select("operator_id, current_queue_id")
      .lt("last_heartbeat", staleThreshold.toISOString())
      .eq("status", "online");

    if (sessionError) {
      console.error("❌ Failed to fetch stale sessions:", sessionError);
      return;
    }

    if (!staleSessions || staleSessions.length === 0) {
      return;
    }

    console.log(`🔍 Found ${staleSessions.length} stale operator sessions`);

    for (const session of staleSessions) {
      // Mark operator as offline
      await supabase
        .from("operator_sessions")
        .update({
          status: "offline",
        })
        .eq("operator_id", session.operator_id);

      // If they had an active queue item, release it
      if (session.current_queue_id) {
        console.log(
          `🔄 Releasing queue ${session.current_queue_id} due to stale heartbeat`,
        );

        // Try regular queue
        const { data: regularRows } = await supabase
          .from("message_queue")
          .update({
            status: "pending",
            assigned_operator_id: null,
            assigned_at: null,
            expires_at: null,
            conversation_assigned: false,
          })
          .eq("id", session.current_queue_id)
          .eq("status", "assigned")
          .select();

        // If released, clear conversation ownership
        if (regularRows?.length > 0) {
          const conversationId = regularRows[0].conversation_id;
          if (conversationId) {
            await supabase
              .from("conversations")
              .update({
                active_operator_id: null,
                active_operator_device: null,
                active_operator_at: null,
              })
              .eq("id", conversationId);
            console.log(
              `✅ Released and cleared ownership for conversation ${conversationId}`,
            );
          }
        }

        // Try stopped queue
        const { data: stoppedRows } = await supabase
          .from("stopped_queue")
          .update({
            status: "pending",
            assigned_operator_id: null,
            assigned_at: null,
            expires_at: null,
          })
          .eq("id", session.current_queue_id)
          .eq("status", "assigned")
          .select();

        if (stoppedRows?.length > 0) {
          const conversationId = stoppedRows[0].conversation_id;
          if (conversationId) {
            await supabase
              .from("conversations")
              .update({
                active_operator_id: null,
                active_operator_device: null,
                active_operator_at: null,
              })
              .eq("id", conversationId);
          }
        }

        // Try poke queue
        await supabase
          .from("poke_queue")
          .update({
            status: "pending",
            assigned_poker_id: null,
            assigned_at: null,
            expires_at: null,
          })
          .eq("id", session.current_queue_id)
          .eq("status", "assigned");
      }
    }

    if (staleSessions.length > 0) {
      console.log(
        `✅ Released ${staleSessions.length} stale operator assignments`,
      );
    }
  } catch (err) {
    console.error("Stale operator cleanup error:", err);
  }
};

// Run stale operator cleanup every 2 minutes
setInterval(cleanupStaleOperators, 2 * 60 * 1000);

app.listen(PORT, () => {
  console.log(`✅ Operator API running on port ${PORT}`);

  // Run once on startup
  populateStoppedQueue();

  // Then every 15 minutes
  setInterval(populateStoppedQueue, 15 * 60 * 1000);
});

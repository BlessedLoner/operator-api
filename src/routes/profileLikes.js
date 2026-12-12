// ==========================================
// PROFILES LIKING MEMBERS
// ==========================================
// Staff (outreach operators, site admins) make a profile like a member.
// Members on the site see a badge; members who are away get an email
// (only if they allow like emails).
//
// Outreach operator (operator token, under /operator):
//   GET  /operator/like-status?user_id=&fictional_profile_id=
//   POST /operator/like-user            { user_id, fictional_profile_id }
// Site admin (under /admin):
//   POST /admin/users/:profileId/like   { fictional_profile_id }
// Member (Supabase session):
//   POST /account/heartbeat             -> { unseen_likes }
//   GET  /account/likes                 -> { likes: [...] }
//   POST /account/likes/seen

import express from "express";
import { wantsEmail, unsubscribeUrl } from "../lib/emailPrefs.js";
import { sendProfileLikedEmail } from "../services/emailService.js";

// Members seen within this window count as "on the site"
export const ACTIVE_WINDOW_MS = 5 * 60 * 1000;

export function isActiveNow(lastActiveAt, now = Date.now()) {
  const t = lastActiveAt ? new Date(lastActiveAt).getTime() : NaN;
  return Number.isFinite(t) && now - t < ACTIVE_WINDOW_MS;
}

export function createProfileLikesRouter({
  supabase,
  rateLimit,
  verifySupabaseUser,
  getBearerToken,
}) {
  const router = express.Router();

  const likeLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    max: 300,
    key: (req) => `profile-like|${req.operator?.id || req.authUser?.id || req.ip}`,
  });

  const outreachOnly = (req, res, next) =>
    req.operator?.operator_type === "outreach"
      ? next()
      : res.status(403).json({ error: "Only outreach operators can like members." });

  async function memberProfile(req) {
    const token = getBearerToken(req);
    const user = token ? await verifySupabaseUser(token) : null;
    if (!user) return null;
    const { data } = await supabase
      .from("user_profiles")
      .select("id")
      .eq("user_id", user.id)
      .maybeSingle();
    return data;
  }

  // Shared by operators and admins
  async function likeMember({ fictionalId, userProfileId, operatorId, adminProfileId }) {
    if (!fictionalId || !userProfileId) {
      return { status: 400, body: { error: "Choose a member and a profile." } };
    }

    const [{ data: profile }, { data: member }] = await Promise.all([
      supabase
        .from("fictional_profiles")
        .select("id, display_name, age, city, state, country, image_url, is_deleted")
        .eq("id", fictionalId)
        .maybeSingle(),
      supabase.from("user_profiles").select("*").eq("id", userProfileId).maybeSingle(),
    ]);
    if (!profile || profile.is_deleted) {
      return { status: 404, body: { error: "Profile not found." } };
    }
    if (!member) return { status: 404, body: { error: "Member not found." } };

    const { data: like, error } = await supabase
      .from("profile_likes")
      .insert({
        fictional_profile_id: profile.id,
        user_profile_id: member.id,
        liked_by_operator: operatorId || null,
        liked_by_admin: adminProfileId || null,
      })
      .select("id")
      .single();
    if (error) {
      if (error.code === "23505") {
        return {
          status: 409,
          body: { error: `${profile.display_name} already liked this member.`, already: true },
        };
      }
      throw error;
    }

    // Away members get an email (if allowed); active ones just see the badge
    let emailed = false;
    const active = isActiveNow(member.last_active_at);
    if (!active && wantsEmail(member, "likes") && member.user_id) {
      try {
        const { data: auth } = await supabase.auth.admin.getUserById(member.user_id);
        const email = auth?.user?.email;
        if (email) {
          await sendProfileLikedEmail({
            to: email,
            profileId: profile.id,
            senderName: profile.display_name,
            senderAge: profile.age,
            senderLocation: [profile.city, profile.state].filter(Boolean).join(", "),
            senderPhoto: profile.image_url,
            unsubscribeUrl: unsubscribeUrl(member.id, "likes"),
          });
          emailed = true;
          await supabase
            .from("profile_likes")
            .update({ emailed_at: new Date().toISOString() })
            .eq("id", like.id);
        }
      } catch (err) {
        console.error("Like email failed:", err.message);
      }
    }

    return { status: 200, body: { success: true, emailed, member_active: active } };
  }

  // ---------------- OPERATOR ----------------

  router.get("/operator/like-status", outreachOnly, async (req, res) => {
    try {
      const { user_id, fictional_profile_id } = req.query;
      if (!user_id || !fictional_profile_id) return res.json({ liked: false });
      const { data, error } = await supabase
        .from("profile_likes")
        .select("id, created_at")
        .eq("user_profile_id", user_id)
        .eq("fictional_profile_id", fictional_profile_id)
        .maybeSingle();
      if (error) throw error;
      res.json({ liked: !!data, liked_at: data?.created_at || null });
    } catch (err) {
      console.error("Like status error:", err.message);
      res.status(500).json({ error: "Could not check the like." });
    }
  });

  router.post("/operator/like-user", outreachOnly, likeLimiter, async (req, res) => {
    try {
      const result = await likeMember({
        fictionalId: req.body?.fictional_profile_id,
        userProfileId: req.body?.user_id,
        operatorId: req.operator.id,
      });
      res.status(result.status).json(result.body);
    } catch (err) {
      console.error("Operator like error:", err.message);
      res.status(500).json({ error: "Could not like this member." });
    }
  });

  // ---------------- SITE ADMIN ----------------

  router.post("/admin/users/:profileId/like", likeLimiter, async (req, res) => {
    try {
      const { data: admin } = await supabase
        .from("user_profiles")
        .select("id")
        .eq("user_id", req.authUser?.id)
        .maybeSingle();
      const result = await likeMember({
        fictionalId: req.body?.fictional_profile_id,
        userProfileId: req.params.profileId,
        adminProfileId: admin?.id,
      });
      res.status(result.status).json(result.body);
    } catch (err) {
      console.error("Admin like error:", err.message);
      res.status(500).json({ error: "Could not like this member." });
    }
  });

  // ---------------- MEMBER ----------------

  const heartbeatLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 10,
    key: (req) => `heartbeat|${req.ip}`,
  });

  router.post("/account/heartbeat", heartbeatLimiter, async (req, res) => {
    try {
      const me = await memberProfile(req);
      if (!me) return res.status(401).json({ error: "Please sign in again." });

      await supabase
        .from("user_profiles")
        .update({ last_active_at: new Date().toISOString() })
        .eq("id", me.id);

      const { count } = await supabase
        .from("profile_likes")
        .select("id", { count: "exact", head: true })
        .eq("user_profile_id", me.id)
        .is("seen_at", null);

      res.json({ unseen_likes: count || 0 });
    } catch (err) {
      console.error("Heartbeat error:", err.message);
      res.status(500).json({ error: "Heartbeat failed." });
    }
  });

  router.get("/account/likes", async (req, res) => {
    try {
      const me = await memberProfile(req);
      if (!me) return res.status(401).json({ error: "Please sign in again." });

      const { data, error } = await supabase
        .from("profile_likes")
        .select(
          "id, created_at, seen_at, fictional_profiles ( id, display_name, age, city, state, image_url, is_deleted )",
        )
        .eq("user_profile_id", me.id)
        .order("created_at", { ascending: false })
        .limit(50);
      if (error) throw error;

      const likes = (data || [])
        .filter((l) => l.fictional_profiles && !l.fictional_profiles.is_deleted)
        .map((l) => {
          const { is_deleted, ...profile } = l.fictional_profiles;
          return { id: l.id, created_at: l.created_at, seen: !!l.seen_at, profile };
        });
      res.json({ likes });
    } catch (err) {
      console.error("Likes list error:", err.message);
      res.status(500).json({ error: "Could not load likes." });
    }
  });

  router.post("/account/likes/seen", async (req, res) => {
    try {
      const me = await memberProfile(req);
      if (!me) return res.status(401).json({ error: "Please sign in again." });
      const { error } = await supabase
        .from("profile_likes")
        .update({ seen_at: new Date().toISOString() })
        .eq("user_profile_id", me.id)
        .is("seen_at", null);
      if (error) throw error;
      res.json({ success: true });
    } catch (err) {
      console.error("Likes seen error:", err.message);
      res.status(500).json({ error: "Could not update likes." });
    }
  });

  return router;
}

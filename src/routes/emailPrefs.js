// ==========================================
// MEMBER EMAIL SETTINGS + ONE-CLICK UNSUBSCRIBE
// ==========================================
//   GET  /account/email-preferences   (signed-in member)
//   POST /account/email-preferences   { messages?: bool, likes?: bool }
//   GET  /email/unsubscribe?u=&k=&t=  (link in every email, no sign-in)
//   POST /email/unsubscribe?u=&k=&t=  (mail apps' one-click button)

import express from "express";
import { EMAIL_KINDS, isValidUnsubscribe } from "../lib/emailPrefs.js";

const COLUMNS = Object.values(EMAIL_KINDS).join(", ");

function toPrefs(row) {
  return {
    messages: row?.email_new_messages !== false,
    likes: row?.email_new_likes !== false,
  };
}

function page(title, text) {
  return `<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title></head>
<body style="margin:0;background:#fdf6f8;font-family:Arial,sans-serif;color:#2b1d24">
<div style="max-width:440px;margin:12vh auto;padding:32px;background:#fff;border-radius:16px;border:1px solid #f0e3e8;text-align:center">
<h1 style="font-size:22px;margin:0 0 12px">${title}</h1>
<p style="color:#6b5b63;line-height:1.5">${text}</p>
<a href="https://www.strippals.com/settings" style="display:inline-block;margin-top:16px;color:#d63384">Manage email settings</a>
</div></body></html>`;
}

export function createEmailPrefsRouter({ supabase, verifySupabaseUser, getBearerToken }) {
  const router = express.Router();

  async function memberProfileId(req) {
    const token = getBearerToken(req);
    const user = token ? await verifySupabaseUser(token) : null;
    if (!user) return null;
    const { data } = await supabase
      .from("user_profiles")
      .select("id")
      .eq("user_id", user.id)
      .maybeSingle();
    return data?.id || null;
  }

  router.get("/account/email-preferences", async (req, res) => {
    try {
      const profileId = await memberProfileId(req);
      if (!profileId) return res.status(401).json({ error: "Please sign in again." });
      const { data, error } = await supabase
        .from("user_profiles")
        .select(COLUMNS)
        .eq("id", profileId)
        .single();
      if (error) throw error;
      res.json(toPrefs(data));
    } catch (err) {
      console.error("Email preferences load failed:", err.message);
      res.status(500).json({ error: "Could not load email settings." });
    }
  });

  router.post("/account/email-preferences", async (req, res) => {
    try {
      const profileId = await memberProfileId(req);
      if (!profileId) return res.status(401).json({ error: "Please sign in again." });

      const update = {};
      for (const [kind, column] of Object.entries(EMAIL_KINDS)) {
        if (typeof req.body?.[kind] === "boolean") update[column] = req.body[kind];
      }
      if (!Object.keys(update).length) {
        return res.status(400).json({ error: "Nothing to update." });
      }

      const { data, error } = await supabase
        .from("user_profiles")
        .update(update)
        .eq("id", profileId)
        .select(COLUMNS)
        .single();
      if (error) throw error;
      res.json(toPrefs(data));
    } catch (err) {
      console.error("Email preferences save failed:", err.message);
      res.status(500).json({ error: "Could not save email settings." });
    }
  });

  async function unsubscribe(req) {
    const { u, k, t } = req.query;
    if (!isValidUnsubscribe(u, k, t)) return false;
    const update =
      k === "all"
        ? Object.fromEntries(Object.values(EMAIL_KINDS).map((c) => [c, false]))
        : { [EMAIL_KINDS[k]]: false };
    const { error } = await supabase.from("user_profiles").update(update).eq("id", u);
    if (error) throw error;
    return true;
  }

  router.get("/email/unsubscribe", async (req, res) => {
    try {
      const ok = await unsubscribe(req);
      res
        .status(ok ? 200 : 400)
        .type("html")
        .send(
          ok
            ? page(
                "You're unsubscribed",
                req.query.k === "likes"
                  ? "You won't get emails when someone likes your profile."
                  : "You won't get emails about new messages.",
              )
            : page("Link not valid", "This unsubscribe link is broken or out of date."),
        );
    } catch (err) {
      console.error("Unsubscribe failed:", err.message);
      res.status(500).type("html").send(page("Something went wrong", "Please try again later."));
    }
  });

  router.post("/email/unsubscribe", async (req, res) => {
    try {
      const ok = await unsubscribe(req);
      res.status(ok ? 200 : 400).json({ ok });
    } catch (err) {
      console.error("Unsubscribe failed:", err.message);
      res.status(500).json({ ok: false });
    }
  });

  return router;
}

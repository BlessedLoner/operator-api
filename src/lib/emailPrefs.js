// ==========================================
// MEMBER EMAIL PREFERENCES + UNSUBSCRIBE LINKS
// ==========================================
// Preferences live on user_profiles (email_new_messages, email_new_likes).
// A missing column/value counts as "on", matching the database default.
// Unsubscribe links carry an HMAC so nobody can unsubscribe someone else.

import crypto from "crypto";

export const EMAIL_KINDS = {
  messages: "email_new_messages",
  likes: "email_new_likes",
};

const API_BASE =
  process.env.PUBLIC_API_URL ||
  "https://operator-api-production-de23.up.railway.app";

function linkSecret() {
  return process.env.EMAIL_LINK_SECRET || process.env.OPERATOR_JWT_SECRET || "";
}

// True unless the member switched this kind of email off
export function wantsEmail(profile, kind) {
  const column = EMAIL_KINDS[kind];
  return !!profile && !!column && profile[column] !== false;
}

function sign(profileId, kind) {
  return crypto
    .createHmac("sha256", linkSecret())
    .update(`${profileId}:${kind}`)
    .digest("hex");
}

export function unsubscribeUrl(profileId, kind) {
  if (!linkSecret() || !profileId) return null;
  const params = new URLSearchParams({ u: profileId, k: kind, t: sign(profileId, kind) });
  return `${API_BASE}/email/unsubscribe?${params}`;
}

export function isValidUnsubscribe(profileId, kind, token) {
  if (!linkSecret() || !profileId || !(kind in EMAIL_KINDS || kind === "all")) {
    return false;
  }
  const expected = Buffer.from(sign(profileId, kind), "utf8");
  const given = Buffer.from(String(token || ""), "utf8");
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}

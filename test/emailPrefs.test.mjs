process.env.EMAIL_LINK_SECRET = "test-secret-for-links-1234567890";
const { wantsEmail, unsubscribeUrl, isValidUnsubscribe } = await import("../src/lib/emailPrefs.js");
let pass = 0, fail = 0;
const t = (name, ok) => { ok ? pass++ : (fail++, console.log("FAIL", name)); };

t("missing column counts as on", wantsEmail({}, "messages"));
t("explicit true", wantsEmail({ email_new_messages: true }, "messages"));
t("explicit false", !wantsEmail({ email_new_messages: false }, "messages"));
t("likes separate", wantsEmail({ email_new_messages: false }, "likes"));
t("no profile", !wantsEmail(null, "messages"));
t("unknown kind", !wantsEmail({}, "spam"));

const url = new URL(unsubscribeUrl("abc-123", "likes"));
const u = url.searchParams.get("u"), k = url.searchParams.get("k"), tok = url.searchParams.get("t");
t("url path", url.pathname === "/email/unsubscribe");
t("valid token", isValidUnsubscribe(u, k, tok));
t("other user rejected", !isValidUnsubscribe("abc-124", k, tok));
t("other kind rejected", !isValidUnsubscribe(u, "messages", tok));
t("bad token rejected", !isValidUnsubscribe(u, k, "x"));
t("empty token rejected", !isValidUnsubscribe(u, k, undefined));
t("bad kind rejected", !isValidUnsubscribe(u, "admin", tok));

console.log(`emailPrefs: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);

// Offline tests for the Flutterwave routes: fake Supabase + fake Flutterwave API.
// Run: npm test   (no network, no database, no real keys)
import crypto from "crypto";
import path from "path";
import { createRequire } from "module";
import { pathToFileURL, fileURLToPath } from "url";

const API_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const require = createRequire(`${API_DIR}/package.json`);
const express = require("express");
const { createFlutterwaveRouter } = await import(
  pathToFileURL(`${API_DIR}/src/routes/flutterwave.js`).href
);
const { isValidWebhookHash } = await import(
  pathToFileURL(`${API_DIR}/src/lib/flutterwave.js`).href
);

const SECRET = "FLWSECK_TEST-fake-secret-for-offline-tests";
const HASH = "my-random-webhook-hash";
process.env.FLUTTERWAVE_PUBLIC_KEY = "FLWPUBK_TEST-fake-public";
process.env.FLUTTERWAVE_SECRET_KEY = SECRET;
process.env.FLUTTERWAVE_WEBHOOK_HASH = HASH;
process.env.PAYMENT_CURRENCY = "USD";

let passed = 0;
let failed = 0;
function check(name, cond) {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.log(`  FAIL ${name}`);
  }
}

// ---------------- fake database ----------------
const db = {
  user_profiles: [
    { id: "prof-alice", user_id: "auth-alice" },
    { id: "prof-bob", user_id: "auth-bob" },
  ],
  credit_packages: [
    { id: "pkg-25", name: "25 Credits", credits: 25, bonus_credits: 0, price_usd: 35, active: true },
    { id: "pkg-off", name: "Old", credits: 5, bonus_credits: 0, price_usd: 5, active: false },
  ],
  credits: [
    { user_id: "prof-alice", balance: 0 },
    { user_id: "prof-bob", balance: 0 },
  ],
  payment_transactions: [],
};
let addCreditsCalls = 0;

function table(name) {
  const filters = [];
  let op = "select";
  let payload = null;
  const q = {
    select() {
      return q;
    },
    eq(col, val) {
      filters.push((r) => r[col] === val);
      return q;
    },
    is(col, val) {
      filters.push((r) => (r[col] ?? null) === val);
      return q;
    },
    insert(row) {
      op = "insert";
      payload = row;
      return q;
    },
    update(patch) {
      op = "update";
      payload = patch;
      return q;
    },
    run() {
      const rows = db[name];
      if (op === "insert") {
        const row = { id: crypto.randomUUID(), status: "initialized", credited_at: null, ...payload };
        rows.push(row);
        return [row];
      }
      const matched = rows.filter((r) => filters.every((f) => f(r)));
      if (op === "update") matched.forEach((r) => Object.assign(r, payload));
      return matched;
    },
    maybeSingle() {
      return Promise.resolve({ data: q.run()[0] ?? null, error: null });
    },
    single() {
      const r = q.run()[0];
      return Promise.resolve({ data: r ?? null, error: r ? null : { message: "none" } });
    },
    then(resolve) {
      resolve({ data: q.run(), error: null });
    },
  };
  return q;
}

// Mirrors grant_payment_credits() in sql/2026-11-16_paystack_payments.sql
async function rpc(fn, args) {
  if (fn !== "grant_payment_credits") throw new Error("unexpected rpc " + fn);
  const tx = db.payment_transactions.find((r) => r.reference === args.p_reference);
  if (!tx) return { data: "not_found", error: null };
  if (tx.credited_at) return { data: "already_credited", error: null };
  if (
    args.p_amount_subunit !== tx.amount_subunit ||
    args.p_currency.toUpperCase() !== tx.currency.toUpperCase()
  ) {
    tx.status = "mismatch";
    return { data: "mismatch", error: null };
  }
  addCreditsCalls++;
  db.credits.find((c) => c.user_id === tx.user_profile_id).balance += tx.total_credits;
  tx.status = "success";
  tx.credited_at = new Date().toISOString();
  return { data: "credited", error: null };
}

const supabase = { from: table, rpc };

// ---------------- fake Flutterwave API ----------------
// tx_ref -> { id, status, amount (major units), currency }
const flw = {};
let nextId = 1000;
const pay = (txRef, fields) => {
  flw[txRef] = { id: nextId++, ...fields };
  return flw[txRef].id;
};
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, opts = {}) => {
  const u = String(url);
  if (!u.startsWith("https://api.flutterwave.com")) return realFetch(url, opts);
  if (opts.headers?.Authorization !== `Bearer ${SECRET}`) {
    return new Response(JSON.stringify({ status: "error", message: "Invalid authorization key" }), { status: 401 });
  }
  const reply = (tx) =>
    tx
      ? new Response(JSON.stringify({ status: "success", data: { charged_amount: tx.amount, ...tx } }))
      : new Response(JSON.stringify({ status: "error", message: "No transaction was found for this id" }), { status: 400 });

  const byRef = u.match(/verify_by_reference\?tx_ref=(.+)$/);
  if (byRef) {
    const ref = decodeURIComponent(byRef[1]);
    return reply(flw[ref] ? { tx_ref: ref, ...flw[ref] } : null);
  }
  const byId = u.match(/\/transactions\/(\d+)\/verify$/);
  if (byId) {
    const entry = Object.entries(flw).find(([, t]) => String(t.id) === byId[1]);
    return reply(entry ? { tx_ref: entry[0], ...entry[1] } : null);
  }
  return new Response("{}", { status: 404 });
};

// ---------------- app under test ----------------
const tokens = { "tok-alice": { id: "auth-alice", email: "alice@example.com" }, "tok-bob": { id: "auth-bob", email: "bob@example.com" } };
const app = express();
app.use(express.json());
app.use(
  "/payments/flutterwave",
  createFlutterwaveRouter({
    supabase,
    verifySupabaseUser: async (t) => tokens[t] ?? null,
    getBearerToken: (req) => (req.headers.authorization || "").replace(/^Bearer /, "") || null,
  }),
);
const server = app.listen(0);
const base = `http://127.0.0.1:${server.address().port}/payments/flutterwave`;

const call = (p, { token, method = "GET", body, headers = {} } = {}) =>
  realFetch(base + p, {
    method,
    headers: {
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body ? { "Content-Type": "application/json" } : {}),
      ...headers,
    },
    body: body ? JSON.stringify(body) : undefined,
  }).then(async (r) => ({ status: r.status, json: await r.json().catch(() => null) }));

const webhook = (txRef, id, hash = HASH) =>
  call("/webhook", {
    method: "POST",
    body: { event: "charge.completed", data: { id, tx_ref: txRef, status: "successful" } },
    headers: hash ? { "verif-hash": hash } : {},
  });
const initialize = (token) =>
  call("/initialize", { method: "POST", token, body: { package_id: "pkg-25", amount: 0.01 } });
const balance = (p) => db.credits.find((c) => c.user_id === p).balance;

try {
  console.log("\nWebhook hash check");
  check("matching hash accepted", isValidWebhookHash(HASH, HASH));
  check("wrong hash rejected", !isValidWebhookHash("nope", HASH));
  check("missing hash rejected", !isValidWebhookHash(undefined, HASH));

  console.log("\nUnauthorized requests");
  let r = await call("/initialize", { method: "POST", body: { package_id: "pkg-25" } });
  check("initialize without login -> 401", r.status === 401);
  r = await call("/initialize", { method: "POST", token: "tok-forged", body: { package_id: "pkg-25" } });
  check("initialize with invalid token -> 401", r.status === 401);
  r = await call("/verify/anything");
  check("verify without login -> 401", r.status === 401);

  console.log("\nInitialize uses server-side price");
  r = await initialize("tok-alice");
  check("initialize ok", r.status === 200 && r.json.checkout?.tx_ref);
  const c = r.json.checkout;
  check("amount from DB ($35, major units), not body", c.amount === 35 && c.currency === "USD");
  check("public key (not secret) sent to browser", c.public_key.startsWith("FLWPUBK") && !JSON.stringify(r.json).includes("FLWSECK"));
  check("card only, neutral description", c.payment_options === "card" && c.customizations.description === "25 credits");
  const refA = r.json.reference;
  const rowA = db.payment_transactions.find((x) => x.reference === refA);
  check("row saved as flutterwave, 3500 cents, 25 credits", rowA?.provider === "flutterwave" && rowA.amount_subunit === 3500 && rowA.total_credits === 25);
  r = await call("/initialize", { method: "POST", token: "tok-alice", body: { package_id: "pkg-off" } });
  check("inactive package -> 404", r.status === 404);

  console.log("\nNot paid yet / cancelled");
  r = await call(`/verify/${refA}`, { token: "tok-alice" });
  check("no transaction yet -> pending, no credits", r.json.status === "pending" && balance("prof-alice") === 0);

  console.log("\nInvalid / foreign reference");
  r = await call("/verify/sp_doesnotexist", { token: "tok-alice" });
  check("unknown reference -> 404", r.status === 404);
  r = await call(`/verify/${refA}`, { token: "tok-bob" });
  check("another user's reference -> 404", r.status === 404);

  console.log("\nSuccessful payment, then duplicates");
  const idA = pay(refA, { status: "successful", amount: 35, currency: "USD" });
  r = await call(`/verify/${refA}`, { token: "tok-alice" });
  check("verify -> success", r.json.status === "success");
  check("25 credits added", balance("prof-alice") === 25);
  r = await call(`/verify/${refA}`, { token: "tok-alice" });
  check("second verify -> success, no extra credits", r.json.status === "success" && balance("prof-alice") === 25);
  r = await webhook(refA, idA);
  check("webhook after verify -> 200", r.status === 200);
  r = await webhook(refA, idA);
  check("webhook retry -> 200", r.status === 200);
  check("still exactly 25 credits", balance("prof-alice") === 25 && addCreditsCalls === 1);

  console.log("\nConcurrent duplicate callbacks");
  r = await initialize("tok-bob");
  const refB = r.json.reference;
  const idB = pay(refB, { status: "successful", amount: 35, currency: "USD" });
  await Promise.all([webhook(refB, idB), webhook(refB, idB), call(`/verify/${refB}`, { token: "tok-bob" })]);
  check("bob credited exactly once (25)", balance("prof-bob") === 25);

  console.log("\nForged webhooks");
  r = await initialize("tok-bob");
  const refC = r.json.reference;
  const idC = pay(refC, { status: "successful", amount: 35, currency: "USD" });
  r = await webhook(refC, idC, "wrong-hash");
  check("wrong verif-hash -> 401", r.status === 401);
  r = await webhook(refC, idC, null);
  check("no verif-hash -> 401", r.status === 401);
  check("no credits from forged webhooks", balance("prof-bob") === 25);
  r = await webhook(refC, idA);
  check("webhook pointing at another payment's id -> no credits", r.status === 200 && balance("prof-bob") === 25);

  console.log("\nAmount edited in the browser / wrong currency");
  flw[refC] = { ...flw[refC], amount: 0.01 };
  r = await call(`/verify/${refC}`, { token: "tok-bob" });
  check("paid $0.01 for $35 package -> mismatch, no credits", r.json.status === "mismatch" && balance("prof-bob") === 25);
  r = await initialize("tok-bob");
  const refD = r.json.reference;
  pay(refD, { status: "successful", amount: 35, currency: "NGN" });
  r = await call(`/verify/${refD}`, { token: "tok-bob" });
  check("paid 35 NGN instead of USD -> mismatch, no credits", r.json.status === "mismatch" && balance("prof-bob") === 25);

  console.log("\nFailed and cancelled payments");
  r = await initialize("tok-alice");
  const refE = r.json.reference;
  pay(refE, { status: "failed", amount: 35, currency: "USD" });
  r = await call(`/verify/${refE}`, { token: "tok-alice" });
  check("declined card -> failed, no credits", r.json.status === "failed" && balance("prof-alice") === 25);
  r = await initialize("tok-alice");
  const refF = r.json.reference;
  pay(refF, { status: "cancelled", amount: 35, currency: "USD" });
  r = await call(`/verify/${refF}`, { token: "tok-alice" });
  check("cancelled -> abandoned, no credits", r.json.status === "abandoned" && balance("prof-alice") === 25);

  console.log("\nNot configured");
  delete process.env.FLUTTERWAVE_SECRET_KEY;
  r = await initialize("tok-alice");
  check("no secret key -> 503, API keeps running", r.status === 503);
  delete process.env.FLUTTERWAVE_WEBHOOK_HASH;
  r = await webhook(refA, idA, "");
  check("no webhook hash configured -> webhook rejected", r.status === 401);
} catch (err) {
  failed++;
  console.error("Test crashed:", err);
} finally {
  server.close();
  console.log(`\n${passed} passed, ${failed} failed`);
  process.exitCode = failed ? 1 : 0;
}

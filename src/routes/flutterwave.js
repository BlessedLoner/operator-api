// ==========================================
// FLUTTERWAVE CHECKOUT ROUTES  (/payments/flutterwave/*)
// ==========================================
// Flow:
//   1. POST /initialize (signed-in user) -> we price the package from the
//      database, save a payment row and return what Flutterwave Inline
//      needs (public key, tx_ref, amount, currency).
//   2. The browser opens the Flutterwave popup with those values.
//   3. GET /verify/:reference (signed-in user) and POST /webhook
//      (Flutterwave) both re-check the payment with Flutterwave's verify API
//      and grant credits through grant_payment_credits(), which credits each
//      reference once and rejects a wrong amount or currency (so editing the
//      amount in the browser can't buy credits cheaply).
// A browser redirect or "successful" callback is never trusted on its own.

import express from "express";
import {
  getFlutterwaveKeys,
  isFlutterwaveConfigured,
  isValidWebhookHash,
  verifyById,
  verifyByReference,
  toVerifiedPayment,
  newTxRef,
} from "../lib/flutterwave.js";
import {
  PAYMENT_UNAVAILABLE,
  createCheckoutHelpers,
  getCheckoutCurrency,
} from "../lib/checkout.js";

// Minimum charge in subunits per currency (USD $1.00 is a safe floor).
const MIN_AMOUNT_SUBUNIT = { USD: 100, NGN: 10000 };

export function createFlutterwaveRouter({
  supabase,
  verifySupabaseUser,
  getBearerToken,
  initializeLimiter,
}) {
  const router = express.Router();
  const {
    requireBuyer,
    getBalance,
    loadPackage,
    loadOwnPayment,
    grantCredits,
    recordStatus,
  } = createCheckoutHelpers({ supabase, verifySupabaseUser, getBearerToken });

  // What a verified Flutterwave transaction means for our payment row.
  async function settle(row, data) {
    const verified = toVerifiedPayment(data);

    if (!data || verified.reference !== row.reference) {
      return "mismatch";
    }

    if (verified.status === "success") {
      return grantCredits(row, verified);
    }

    await recordStatus(row, verified.status, verified.providerId);
    return verified.status;
  }

  // ------------------------------------------
  // POST /initialize  { package_id }
  // ------------------------------------------
  const initializeHandlers = [requireBuyer];
  if (initializeLimiter) initializeHandlers.push(initializeLimiter);

  router.post("/initialize", ...initializeHandlers, async (req, res) => {
    if (!isFlutterwaveConfigured()) {
      return res.status(503).json({ error: PAYMENT_UNAVAILABLE });
    }

    const { package_id } = req.body || {};
    if (!package_id) {
      return res.status(400).json({ error: "Missing package_id" });
    }

    const { user, profileId } = req.buyer;
    if (!user.email) {
      return res
        .status(400)
        .json({ error: "Add an email address to your account to pay." });
    }

    try {
      const pkg = await loadPackage(package_id);
      if (!pkg) {
        return res.status(404).json({ error: "Credit package not found" });
      }

      const currency = getCheckoutCurrency();
      const amountSubunit = Math.round(Number(pkg.price_usd) * 100);
      const credits = Number(pkg.credits || 0);
      const bonus = Number(pkg.bonus_credits || 0);
      const totalCredits = credits + bonus;

      if (
        !Number.isInteger(amountSubunit) ||
        amountSubunit < (MIN_AMOUNT_SUBUNIT[currency] || 1)
      ) {
        return res.status(400).json({ error: "Invalid package price" });
      }
      if (totalCredits <= 0) {
        return res.status(400).json({ error: "Invalid package" });
      }

      const txRef = newTxRef();

      const { error: insertError } = await supabase
        .from("payment_transactions")
        .insert({
          provider: "flutterwave",
          reference: txRef,
          user_profile_id: profileId,
          auth_user_id: user.id,
          package_id: pkg.id,
          credits,
          bonus_credits: bonus,
          total_credits: totalCredits,
          amount_subunit: amountSubunit,
          currency,
        })
        .select("id")
        .single();

      if (insertError) {
        console.error("Flutterwave: failed to save payment row:", insertError);
        return res.status(500).json({ error: PAYMENT_UNAVAILABLE });
      }

      // Name shown at the top of the payment window: the member's own
      // StripPals username, so Flutterwave doesn't fill in a name of its own.
      const { data: profileRow } = await supabase
        .from("user_profiles")
        .select("display_name")
        .eq("id", profileId)
        .maybeSingle();
      const customerName = profileRow?.display_name?.trim() || undefined;

      // Everything the popup needs. The public key is meant to be public.
      return res.json({
        provider: "flutterwave",
        reference: txRef,
        checkout: {
          public_key: getFlutterwaveKeys().publicKey,
          tx_ref: txRef,
          amount: amountSubunit / 100,
          currency,
          payment_options: "card",
          customer: { email: user.email, name: customerName },
          // Neutral wording shown in the payment window
          customizations: {
            title: process.env.CHECKOUT_TITLE || "StripPals",
            description: `${totalCredits} credits`,
            logo: process.env.CHECKOUT_LOGO_URL || undefined,
          },
        },
        package: {
          id: pkg.id,
          name: pkg.name,
          total_credits: totalCredits,
          price: amountSubunit / 100,
          currency,
        },
      });
    } catch (err) {
      console.error("Flutterwave initialize error:", err);
      return res.status(500).json({ error: PAYMENT_UNAVAILABLE });
    }
  });

  // ------------------------------------------
  // GET /verify/:reference
  // ------------------------------------------
  router.get("/verify/:reference", requireBuyer, async (req, res) => {
    const { user, profileId } = req.buyer;

    try {
      const row = await loadOwnPayment(req.params.reference, user.id);
      if (!row) {
        return res.status(404).json({ error: "Payment not found" });
      }

      if (row.credited_at) {
        return res.json({
          status: "success",
          credits_added: row.total_credits,
          balance: await getBalance(profileId),
        });
      }

      if (!isFlutterwaveConfigured()) {
        return res.status(503).json({ error: PAYMENT_UNAVAILABLE });
      }

      let data;
      try {
        data = await verifyByReference(row.reference);
      } catch (err) {
        // Flutterwave 404s a tx_ref that was never paid (popup closed).
        console.warn("Flutterwave verify failed:", err.message);
        return res.json({ status: "pending", balance: await getBalance(profileId) });
      }

      const status = await settle(row, data);

      return res.json({
        status,
        credits_added: status === "success" ? row.total_credits : 0,
        balance: await getBalance(profileId),
      });
    } catch (err) {
      console.error("Flutterwave verify error:", err);
      return res.status(500).json({ error: "Could not check your payment yet." });
    }
  });

  // ------------------------------------------
  // POST /webhook   (JSON body; verified by the verif-hash header)
  // ------------------------------------------
  router.post("/webhook", async (req, res) => {
    const { webhookHash } = getFlutterwaveKeys();
    if (!isValidWebhookHash(req.get("verif-hash"), webhookHash)) {
      return res.status(401).send("Invalid signature");
    }

    const event = req.body || {};

    // Only completed charges can grant credits; acknowledge the rest.
    if (event.event !== "charge.completed" || !event.data?.id) {
      return res.sendStatus(200);
    }

    try {
      const { data: row } = await supabase
        .from("payment_transactions")
        .select("*")
        .eq("reference", event.data.tx_ref)
        .maybeSingle();

      if (!row || row.provider !== "flutterwave") {
        console.warn("Flutterwave webhook for unknown tx_ref:", event.data.tx_ref);
        return res.sendStatus(200);
      }

      if (row.credited_at) {
        return res.sendStatus(200);
      }

      // Never trust the webhook payload alone: ask Flutterwave again.
      const data = await verifyById(event.data.id);
      const status = await settle(row, data);
      console.log(`💳 Flutterwave webhook ${row.reference}: ${status}`);

      return res.sendStatus(200);
    } catch (err) {
      // Non-200 makes Flutterwave retry later (if retries are enabled).
      console.error("Flutterwave webhook error:", err);
      return res.sendStatus(500);
    }
  });

  return router;
}

// ==========================================
// SHARED CHECKOUT HELPERS (any payment provider)
// ==========================================

export const PAYMENT_UNAVAILABLE =
  "Payments are temporarily unavailable. Please try again later.";

// Which gateway new checkouts use: "paystack" (default) or "flutterwave".
export function getActiveProvider() {
  const value = (process.env.PAYMENT_PROVIDER || "paystack").toLowerCase();
  return value === "flutterwave" ? "flutterwave" : "paystack";
}

// Currency packages are charged in. PAYSTACK_CURRENCY is the older name.
export function getCheckoutCurrency() {
  return (
    process.env.PAYMENT_CURRENCY ||
    process.env.PAYSTACK_CURRENCY ||
    "USD"
  ).toUpperCase();
}

export function createCheckoutHelpers({
  supabase,
  verifySupabaseUser,
  getBearerToken,
}) {
  // Signed-in buyer from the Supabase access token (never from the body)
  async function requireBuyer(req, res, next) {
    try {
      const token = getBearerToken(req);
      const user = token ? await verifySupabaseUser(token) : null;
      if (!user) {
        return res.status(401).json({ error: "Please sign in again." });
      }

      const { data: profile } = await supabase
        .from("user_profiles")
        .select("id")
        .eq("user_id", user.id)
        .maybeSingle();

      if (!profile) {
        return res.status(404).json({ error: "User profile not found" });
      }

      req.buyer = { user, profileId: profile.id };
      next();
    } catch (err) {
      console.error("Checkout auth error:", err);
      res.status(500).json({ error: "Authentication failed" });
    }
  }

  async function getBalance(profileId) {
    const { data } = await supabase
      .from("credits")
      .select("balance")
      .eq("user_id", profileId)
      .maybeSingle();
    return data?.balance ?? null;
  }

  // Load an active package; price and credits always come from the database.
  async function loadPackage(packageId) {
    const { data: pkg, error } = await supabase
      .from("credit_packages")
      .select("id, name, credits, bonus_credits, price_usd, active")
      .eq("id", packageId)
      .eq("active", true)
      .maybeSingle();

    return error ? null : pkg;
  }

  // The buyer's own payment row, or null (same answer for "missing" and
  // "someone else's" so references can't be probed).
  async function loadOwnPayment(reference, userId) {
    const { data: row } = await supabase
      .from("payment_transactions")
      .select("*")
      .eq("reference", reference)
      .maybeSingle();

    return row && row.auth_user_id === userId ? row : null;
  }

  // Grant credits for a verified payment. The database function credits a
  // reference at most once and rejects amount/currency mismatches.
  async function grantCredits(row, verified) {
    const { data: result, error } = await supabase.rpc("grant_payment_credits", {
      p_reference: row.reference,
      p_amount_subunit: verified.amountSubunit,
      p_currency: String(verified.currency || ""),
      p_provider_transaction_id: verified.providerId ?? null,
      p_verification: verified.details,
    });

    if (error) throw error;

    if (result === "credited" || result === "already_credited") return "success";
    return result === "mismatch" ? "mismatch" : "failed";
  }

  // Record a non-final or failed state, never touching a credited row.
  async function recordStatus(row, status, providerId) {
    await supabase
      .from("payment_transactions")
      .update({
        status,
        provider_transaction_id: providerId ?? null,
        updated_at: new Date().toISOString(),
      })
      .eq("id", row.id)
      .is("credited_at", null);
  }

  return {
    requireBuyer,
    getBalance,
    loadPackage,
    loadOwnPayment,
    grantCredits,
    recordStatus,
  };
}

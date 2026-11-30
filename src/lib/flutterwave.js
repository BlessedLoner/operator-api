// ==========================================
// FLUTTERWAVE API CLIENT (server-only)
// ==========================================
// Docs: https://developer.flutterwave.com/docs/collections-inflow/inline
//       https://developer.flutterwave.com/docs/transaction-verification
//       https://developer.flutterwave.com/docs/webhooks
// - The browser opens Flutterwave Inline with our public key and tx_ref.
// - Verify: GET /v3/transactions/:id/verify or
//           GET /v3/transactions/verify_by_reference?tx_ref=...
//   (amounts are in major units, e.g. 35 for $35.00)
// - Webhooks carry the secret hash we set in the dashboard in the
//   verif-hash header.
//
// Never throws at import time, so the API keeps running without keys.

import crypto from "crypto";

const FLUTTERWAVE_API = "https://api.flutterwave.com/v3";

export function getFlutterwaveKeys() {
  return {
    publicKey: process.env.FLUTTERWAVE_PUBLIC_KEY || "",
    secretKey: process.env.FLUTTERWAVE_SECRET_KEY || "",
    webhookHash: process.env.FLUTTERWAVE_WEBHOOK_HASH || "",
  };
}

export function isFlutterwaveConfigured() {
  const { publicKey, secretKey } = getFlutterwaveKeys();
  return publicKey.startsWith("FLWPUBK") && secretKey.startsWith("FLWSECK");
}

async function flutterwaveRequest(path) {
  const { secretKey } = getFlutterwaveKeys();
  if (!secretKey) {
    throw new Error("FLUTTERWAVE_SECRET_KEY is not configured");
  }

  const res = await fetch(`${FLUTTERWAVE_API}${path}`, {
    headers: {
      Authorization: `Bearer ${secretKey}`,
      "Content-Type": "application/json",
    },
    signal: AbortSignal.timeout(15000),
  });

  const json = await res.json().catch(() => null);

  // `status` here is the API call result ("success"/"error"), not the
  // payment's; the payment status is data.status.
  if (!res.ok || json?.status !== "success") {
    const err = new Error(
      json?.message || `Flutterwave request failed (${res.status})`,
    );
    err.httpStatus = res.status;
    throw err;
  }

  return json.data;
}

export function verifyById(transactionId) {
  return flutterwaveRequest(
    `/transactions/${encodeURIComponent(String(transactionId))}/verify`,
  );
}

export function verifyByReference(txRef) {
  return flutterwaveRequest(
    `/transactions/verify_by_reference?tx_ref=${encodeURIComponent(txRef)}`,
  );
}

// Constant-time check of the verif-hash header against our secret hash.
export function isValidWebhookHash(headerValue, secretHash) {
  if (typeof headerValue !== "string" || !secretHash) return false;
  const a = Buffer.from(headerValue, "utf8");
  const b = Buffer.from(secretHash, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Map Flutterwave's data.status to ours.
export function mapFlutterwaveStatus(status) {
  switch (String(status || "").toLowerCase()) {
    case "successful":
      return "success";
    case "failed":
      return "failed";
    case "cancelled":
      return "abandoned";
    default:
      return "pending";
  }
}

// Turn a verified transaction into the fields grant_payment_credits needs.
export function toVerifiedPayment(data) {
  return {
    reference: data.tx_ref,
    status: mapFlutterwaveStatus(data.status),
    // Flutterwave amounts are major units (35 = $35.00); we store cents.
    amountSubunit: Math.round(Number(data.amount) * 100),
    currency: data.currency,
    providerId: data.id ?? null,
    details: {
      status: data.status,
      amount: data.amount,
      charged_amount: data.charged_amount ?? null,
      currency: data.currency,
      payment_type: data.payment_type ?? null,
      processor_response: data.processor_response ?? null,
      created_at: data.created_at ?? null,
    },
  };
}

export function newTxRef() {
  return `sp_${crypto.randomUUID().replace(/-/g, "")}`;
}

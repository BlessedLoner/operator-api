// ==========================================
// PROFILE STUDIO
// ==========================================
// Creators (operator_type "creator") submit profiles as drafts.
// Supervisors (managers.role "supervisor") approve, edit or reject them.
// A profile only reaches fictional_profiles (the live site) on approval.
//
// Creator routes (operator token, mounted under /operator):
//   GET  /operator/studio/states?country=US
//   GET  /operator/studio/cities?state_id=
//   GET  /operator/studio/check-name?name=&draft_id=
//   POST /operator/studio/upload-url   { kind: main|gallery|private, ext }
//   GET  /operator/studio/drafts
//   POST /operator/studio/drafts       { data, private_photos }
//   PUT  /operator/studio/drafts/:id   { data, private_photos }  (resubmits)
// Supervisor routes (manager session, mounted under /manager):
//   GET  /manager/profile-drafts?status=pending|rejected|approved
//   GET  /manager/profile-drafts/:id
//   POST /manager/profile-drafts/:id/approve  { data?, private_photos? }
//   POST /manager/profile-drafts/:id/reject   { reasons?, note? }

import crypto from "crypto";
import express from "express";
import {
  cleanProfile,
  cleanPrivatePhotos,
  validUsername,
  buildReviewNote,
  PHOTO_EXTENSIONS,
  COUNTRIES,
} from "../lib/profileDraft.js";

const BUCKET = "Chat-images";
const UPLOAD_KINDS = ["main", "gallery", "private"];

// Escape LIKE wildcards so "ann_a" only matches "ann_a"
const likeExact = (s) => String(s).replace(/[\\%_]/g, (c) => `\\${c}`);

export function createProfileStudioRouter({ supabase, rateLimit, requireRole }) {
  const router = express.Router();
  const storageBase = String(process.env.SUPABASE_URL || "").replace(/\/+$/, "");

  const creatorOnly = (req, res, next) =>
    req.operator?.operator_type === "creator"
      ? next()
      : res.status(403).json({ error: "Profile Studio is for profile creators only." });

  const supervisorOnly = requireRole("supervisor");

  const uploadLimiter = rateLimit({
    windowMs: 10 * 60 * 1000,
    max: 80,
    key: (req) => `studio-upload|${req.operator?.id || req.ip}`,
  });

  // Is this username free? (live profiles + other open drafts)
  async function nameTaken(name, ignoreDraftId, ignoreProfileId) {
    const pattern = likeExact(name);
    const { data: live, error: liveErr } = await supabase
      .from("fictional_profiles")
      .select("id")
      .ilike("display_name", pattern)
      .limit(2);
    if (liveErr) throw liveErr;
    if ((live || []).some((p) => p.id !== ignoreProfileId)) return true;

    let q = supabase
      .from("profile_drafts")
      .select("id")
      .in("status", ["pending", "rejected"])
      .ilike("display_name", pattern)
      .limit(2);
    const { data: drafts, error } = await q;
    if (error) throw error;
    return (drafts || []).some((d) => d.id !== ignoreDraftId);
  }

  function validate(body) {
    const profile = cleanProfile(body?.data, { storageBase });
    const priv = cleanPrivatePhotos(body?.private_photos, { storageBase });
    return { profile, priv, errors: [...profile.errors, ...priv.errors] };
  }

  // ---------------- CREATOR ----------------

  router.get("/operator/studio/states", creatorOnly, async (req, res) => {
    try {
      const country = String(req.query.country || "").toUpperCase();
      if (!COUNTRIES.includes(country)) return res.json({ states: [] });
      const { data, error } = await supabase
        .from("states")
        .select("id, state_name")
        .eq("country_code", country)
        .order("state_name");
      if (error) throw error;
      res.json({ states: data || [] });
    } catch (err) {
      console.error("Studio states error:", err.message);
      res.status(500).json({ error: "Could not load states." });
    }
  });

  router.get("/operator/studio/cities", creatorOnly, async (req, res) => {
    try {
      const stateId = req.query.state_id;
      if (!stateId) return res.json({ cities: [] });
      const cities = [];
      for (let from = 0; ; from += 1000) {
        const { data, error } = await supabase
          .from("cities")
          .select("id, city_name, latitude, longitude")
          .eq("state_id", stateId)
          .order("city_name")
          .range(from, from + 999);
        if (error) throw error;
        cities.push(...(data || []));
        if (!data || data.length < 1000) break;
      }
      res.json({ cities });
    } catch (err) {
      console.error("Studio cities error:", err.message);
      res.status(500).json({ error: "Could not load cities." });
    }
  });

  router.get("/operator/studio/check-name", creatorOnly, async (req, res) => {
    try {
      const name = String(req.query.name || "").trim();
      if (!validUsername(name)) {
        return res.json({ available: false, reason: "Use 3-30 letters, numbers, _ . -" });
      }
      const taken = await nameTaken(name, req.query.draft_id);
      res.json({ available: !taken, reason: taken ? "This username is already taken." : null });
    } catch (err) {
      console.error("Studio name check error:", err.message);
      res.status(500).json({ error: "Could not check the username." });
    }
  });

  router.post("/operator/studio/upload-url", creatorOnly, uploadLimiter, async (req, res) => {
    try {
      const kind = String(req.body?.kind || "");
      const ext = String(req.body?.ext || "").toLowerCase().replace(/^\./, "");
      if (!UPLOAD_KINDS.includes(kind) || !PHOTO_EXTENSIONS.includes(ext)) {
        return res.status(400).json({ error: "Upload JPG, PNG or WebP photos only." });
      }
      const folder = kind === "private" ? "private-photos" : "profile-photos";
      const path = `${folder}/studio-${req.operator.id}/${Date.now()}-${crypto
        .randomBytes(6)
        .toString("hex")}.${ext}`;

      const { data, error } = await supabase.storage
        .from(BUCKET)
        .createSignedUploadUrl(path);
      if (error) throw error;

      const { data: pub } = supabase.storage.from(BUCKET).getPublicUrl(path);
      res.json({ bucket: BUCKET, path: data.path, token: data.token, publicUrl: pub.publicUrl });
    } catch (err) {
      console.error("Studio upload URL error:", err.message);
      res.status(500).json({ error: "Could not start the upload." });
    }
  });

  router.get("/operator/studio/drafts", creatorOnly, async (req, res) => {
    try {
      const { data, error } = await supabase
        .from("profile_drafts")
        .select("*")
        .eq("creator_id", req.operator.id)
        .order("updated_at", { ascending: false })
        .limit(200);
      if (error) throw error;
      res.json({ drafts: data || [] });
    } catch (err) {
      console.error("Studio drafts error:", err.message);
      res.status(500).json({ error: "Could not load your profiles." });
    }
  });

  router.post("/operator/studio/drafts", creatorOnly, async (req, res) => {
    try {
      const { profile, priv, errors } = validate(req.body);
      if (errors.length) return res.status(400).json({ error: errors[0], errors });
      if (await nameTaken(profile.data.display_name)) {
        return res.status(409).json({ error: "This username is already taken." });
      }

      const now = new Date().toISOString();
      const { data, error } = await supabase
        .from("profile_drafts")
        .insert({
          creator_id: req.operator.id,
          status: "pending",
          display_name: profile.data.display_name,
          data: profile.data,
          private_photos: priv.photos,
          submitted_at: now,
          updated_at: now,
        })
        .select()
        .single();
      if (error) {
        if (error.code === "23505") {
          return res.status(409).json({ error: "This username is already taken." });
        }
        throw error;
      }
      res.json({ draft: data });
    } catch (err) {
      console.error("Studio create error:", err.message);
      res.status(500).json({ error: "Could not submit the profile." });
    }
  });

  router.put("/operator/studio/drafts/:id", creatorOnly, async (req, res) => {
    try {
      const { data: draft, error: loadErr } = await supabase
        .from("profile_drafts")
        .select("id, creator_id, status, revision")
        .eq("id", req.params.id)
        .maybeSingle();
      if (loadErr) throw loadErr;
      if (!draft || draft.creator_id !== req.operator.id) {
        return res.status(404).json({ error: "Profile not found." });
      }
      if (draft.status === "approved") {
        return res.status(409).json({ error: "This profile is already approved." });
      }
      // Waiting for review: locked, so the supervisor reviews exactly what
      // was submitted. It opens again if a supervisor sends it back.
      if (draft.status === "pending") {
        return res.status(409).json({
          error: "This profile is waiting for review, so it can't be edited. You can edit it if a supervisor sends it back.",
          locked: true,
        });
      }

      const { profile, priv, errors } = validate(req.body);
      if (errors.length) return res.status(400).json({ error: errors[0], errors });
      if (await nameTaken(profile.data.display_name, draft.id)) {
        return res.status(409).json({ error: "This username is already taken." });
      }

      const now = new Date().toISOString();
      const { data, error } = await supabase
        .from("profile_drafts")
        .update({
          status: "pending",
          display_name: profile.data.display_name,
          data: profile.data,
          private_photos: priv.photos,
          revision: (draft.revision || 1) + (draft.status === "rejected" ? 1 : 0),
          submitted_at: now,
          updated_at: now,
        })
        .eq("id", draft.id)
        .eq("status", "rejected") // only a sent-back profile can be resubmitted
        .select()
        .maybeSingle();
      if (error) {
        if (error.code === "23505") {
          return res.status(409).json({ error: "This username is already taken." });
        }
        throw error;
      }
      if (!data) {
        return res.status(409).json({
          error: "This profile changed while you were editing. Reload and try again.",
        });
      }
      res.json({ draft: data });
    } catch (err) {
      console.error("Studio update error:", err.message);
      res.status(500).json({ error: "Could not save the profile." });
    }
  });

  // ---------------- SUPERVISOR ----------------

  async function withCreators(drafts) {
    const ids = [...new Set(drafts.map((d) => d.creator_id).filter(Boolean))];
    if (!ids.length) return drafts;
    const { data } = await supabase
      .from("operator_accounts")
      .select("id, username, full_name")
      .in("id", ids);
    const byId = new Map((data || []).map((o) => [o.id, o]));
    return drafts.map((d) => ({ ...d, creator: byId.get(d.creator_id) || null }));
  }

  router.get("/manager/profile-drafts", supervisorOnly, async (req, res) => {
    try {
      const status = ["pending", "rejected", "approved"].includes(req.query.status)
        ? req.query.status
        : "pending";
      const { data, error } = await supabase
        .from("profile_drafts")
        .select("*")
        .eq("status", status)
        .order(status === "pending" ? "submitted_at" : "updated_at", {
          ascending: status === "pending",
        })
        .limit(200);
      if (error) throw error;

      const { count } = await supabase
        .from("profile_drafts")
        .select("id", { count: "exact", head: true })
        .eq("status", "pending");

      res.json({ drafts: await withCreators(data || []), pending_count: count || 0 });
    } catch (err) {
      console.error("Review list error:", err.message);
      res.status(500).json({ error: "Could not load profiles to review." });
    }
  });

  router.get("/manager/profile-drafts/:id", supervisorOnly, async (req, res) => {
    try {
      const { data, error } = await supabase
        .from("profile_drafts")
        .select("*")
        .eq("id", req.params.id)
        .maybeSingle();
      if (error) throw error;
      if (!data) return res.status(404).json({ error: "Profile not found." });
      const [draft] = await withCreators([data]);
      res.json({ draft });
    } catch (err) {
      console.error("Review load error:", err.message);
      res.status(500).json({ error: "Could not load the profile." });
    }
  });

  router.post("/manager/profile-drafts/:id/approve", supervisorOnly, async (req, res) => {
    try {
      const { data: draft, error: loadErr } = await supabase
        .from("profile_drafts")
        .select("*")
        .eq("id", req.params.id)
        .maybeSingle();
      if (loadErr) throw loadErr;
      if (!draft) return res.status(404).json({ error: "Profile not found." });
      if (draft.status !== "pending") {
        return res.status(409).json({ error: "Only pending profiles can be approved." });
      }

      // The supervisor may send an edited copy; otherwise use the draft
      const { profile, priv, errors } = validate({
        data: req.body?.data || draft.data,
        private_photos: req.body?.private_photos || draft.private_photos,
      });
      if (errors.length) return res.status(400).json({ error: errors[0], errors });
      if (await nameTaken(profile.data.display_name, draft.id)) {
        return res.status(409).json({ error: "This username is already taken." });
      }

      // Claim the draft first so two supervisors can't approve it twice
      const now = new Date().toISOString();
      const { data: claimed, error: claimErr } = await supabase
        .from("profile_drafts")
        .update({ status: "approved", reviewed_by: req.manager.id, reviewed_at: now, updated_at: now })
        .eq("id", draft.id)
        .eq("status", "pending")
        .select("id");
      if (claimErr) throw claimErr;
      if (!claimed?.length) {
        return res.status(409).json({ error: "Someone else already reviewed this profile." });
      }

      const { data: live, error: insertErr } = await supabase
        .from("fictional_profiles")
        .insert({
          ...profile.data,
          profile_status: "active",
          is_deleted: false,
          created_by_operator: draft.creator_id,
          approved_by_manager: req.manager.id,
          approved_at: now,
        })
        .select("id")
        .single();

      if (insertErr) {
        // Put the draft back so it can be approved again
        await supabase
          .from("profile_drafts")
          .update({ status: "pending", reviewed_by: null, reviewed_at: null })
          .eq("id", draft.id);
        throw insertErr;
      }

      if (priv.photos.length) {
        const { error: photoErr } = await supabase.from("fictional_private_photos").insert(
          priv.photos.map((url, i) => ({
            fictional_profile_id: live.id,
            image_url: url,
            display_order: i,
          })),
        );
        if (photoErr) console.error("Approve private photos error:", photoErr.message);
      }

      await supabase
        .from("profile_drafts")
        .update({
          approved_profile_id: live.id,
          display_name: profile.data.display_name,
          data: profile.data,
          private_photos: priv.photos,
          review_note: null,
        })
        .eq("id", draft.id);

      res.json({ success: true, profile_id: live.id });
    } catch (err) {
      console.error("Approve error:", err.message);
      res.status(500).json({ error: "Could not approve the profile." });
    }
  });

  // ---------------- SITE ADMIN (partners) ----------------
  // Admins on the StripPals site create and edit live profiles directly
  // (no review), using the same rules as the Studio. requireSiteAdmin
  // guards every /admin path.

  const ADMIN_STATUSES = ["active", "inactive", "pending"];

  function adminStatus(value, current) {
    const v = String(value || "").trim().toLowerCase();
    if (ADMIN_STATUSES.includes(v)) return v;
    return current || "active";
  }

  router.get("/admin/fictional-profiles/check-name", async (req, res) => {
    try {
      const name = String(req.query.name || "").trim();
      const id = String(req.query.profile_id || "") || null;
      if (!name) return res.json({ available: false, valid: false });
      let valid = validUsername(name);
      if (!valid && id) {
        // An older username that is not being changed is fine
        const { data } = await supabase
          .from("fictional_profiles")
          .select("display_name")
          .eq("id", id)
          .maybeSingle();
        valid = data?.display_name === name;
      }
      const taken = await nameTaken(name, null, id);
      res.json({ available: !taken, valid });
    } catch (err) {
      console.error("Admin check-name error:", err.message);
      res.status(500).json({ error: "Could not check the username." });
    }
  });

  router.post("/admin/fictional-profiles", async (req, res) => {
    try {
      const profile = cleanProfile(req.body?.data, { storageBase });
      const priv = cleanPrivatePhotos(req.body?.private_photos, { storageBase });
      const errors = [...profile.errors, ...priv.errors];
      if (errors.length) return res.status(400).json({ error: errors[0], errors });
      if (await nameTaken(profile.data.display_name)) {
        return res.status(409).json({ error: "This username is already taken." });
      }

      const now = new Date().toISOString();
      const { data: live, error } = await supabase
        .from("fictional_profiles")
        .insert({
          ...profile.data,
          profile_status: adminStatus(req.body?.data?.profile_status),
          is_deleted: false,
          created_by_admin: req.authUser.id,
          last_edited_by_admin: req.authUser.id,
          last_edited_at: now,
        })
        .select("id")
        .single();
      if (error) throw error;

      if (priv.photos.length) {
        const { error: photoErr } = await supabase.from("fictional_private_photos").insert(
          priv.photos.map((url, i) => ({
            fictional_profile_id: live.id,
            image_url: url,
            display_order: i,
          })),
        );
        if (photoErr) {
          console.error("Admin private photos error:", photoErr.message);
          return res.json({
            success: true,
            profile_id: live.id,
            warning: "Profile saved, but the private photos could not be saved. Edit it to try again.",
          });
        }
      }
      res.json({ success: true, profile_id: live.id });
    } catch (err) {
      console.error("Admin create profile error:", err.message);
      res.status(500).json({ error: "Could not create the profile." });
    }
  });

  router.put("/admin/fictional-profiles/:id", async (req, res) => {
    try {
      const { data: current, error: loadErr } = await supabase
        .from("fictional_profiles")
        .select("*")
        .eq("id", req.params.id)
        .maybeSingle();
      if (loadErr) throw loadErr;
      if (!current) return res.status(404).json({ error: "Profile not found." });

      const { data: oldPrivate, error: privErr } = await supabase
        .from("fictional_private_photos")
        .select("image_url")
        .eq("fictional_profile_id", current.id);
      if (privErr) throw privErr;

      const replacePrivate = Array.isArray(req.body?.private_photos);
      const profile = cleanProfile(req.body?.data, { storageBase, keep: current });
      const priv = replacePrivate
        ? cleanPrivatePhotos(req.body.private_photos, {
            storageBase,
            keep: (oldPrivate || []).map((p) => p.image_url),
          })
        : { photos: [], errors: [] };
      const errors = [...profile.errors, ...priv.errors];
      if (errors.length) return res.status(400).json({ error: errors[0], errors });
      if (await nameTaken(profile.data.display_name, null, current.id)) {
        return res.status(409).json({ error: "This username is already taken." });
      }

      const { error: updErr } = await supabase
        .from("fictional_profiles")
        .update({
          ...profile.data,
          profile_status: adminStatus(req.body?.data?.profile_status, current.profile_status),
          last_edited_by_admin: req.authUser.id,
          last_edited_at: new Date().toISOString(),
        })
        .eq("id", current.id);
      if (updErr) throw updErr;

      if (replacePrivate) {
        const oldUrls = (oldPrivate || []).map((p) => p.image_url);
        const changed =
          oldUrls.length !== priv.photos.length ||
          oldUrls.some((u, i) => u !== priv.photos[i]);
        if (changed) {
          // Insert the new set first, then remove the old rows, so a
          // failure never leaves the profile with no private photos
          const { data: before } = await supabase
            .from("fictional_private_photos")
            .select("id")
            .eq("fictional_profile_id", current.id);
          if (priv.photos.length) {
            const { error: insErr } = await supabase.from("fictional_private_photos").insert(
              priv.photos.map((url, i) => ({
                fictional_profile_id: current.id,
                image_url: url,
                display_order: i,
              })),
            );
            if (insErr) {
              console.error("Admin private photos error:", insErr.message);
              return res.json({
                success: true,
                warning: "Profile saved, but the private photos could not be updated.",
              });
            }
          }
          const oldIds = (before || []).map((r) => r.id);
          if (oldIds.length) {
            await supabase.from("fictional_private_photos").delete().in("id", oldIds);
          }
        }
      }
      res.json({ success: true, profile_id: current.id });
    } catch (err) {
      console.error("Admin update profile error:", err.message);
      res.status(500).json({ error: "Could not save the profile." });
    }
  });

  router.post("/manager/profile-drafts/:id/reject", supervisorOnly, async (req, res) => {
    try {
      // Reasons and note are both optional
      const note = buildReviewNote(req.body?.reasons, req.body?.note);

      const now = new Date().toISOString();
      const { data, error } = await supabase
        .from("profile_drafts")
        .update({
          status: "rejected",
          review_note: note,
          reviewed_by: req.manager.id,
          reviewed_at: now,
          updated_at: now,
        })
        .eq("id", req.params.id)
        .eq("status", "pending")
        .select("id");
      if (error) throw error;
      if (!data?.length) {
        return res.status(409).json({ error: "Only pending profiles can be rejected." });
      }
      res.json({ success: true });
    } catch (err) {
      console.error("Reject error:", err.message);
      res.status(500).json({ error: "Could not reject the profile." });
    }
  });

  return router;
}

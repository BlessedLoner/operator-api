import { cleanProfile, cleanPrivatePhotos, validUsername, isAllowedPhotoUrl } from "../src/lib/profileDraft.js";
let pass = 0, fail = 0;
const t = (name, ok) => { ok ? pass++ : (fail++, console.log("FAIL", name)); };
const base = "https://abc.supabase.co";
const ph = (n) => `${base}/storage/v1/object/public/Chat-images/profile-photos/${n}.jpg`;
const good = {
  display_name: "Sunny_Kate", age: "29", gender: "Female", country: "us", state: "Minnesota",
  city: "Dassel", bio: "Hi there", image_url: ph(1), photos: [ph(2), ph(2), ph(3)],
  interests: "Music, Hiking, Music", tattoo: "Yes", smoker: false, height: "66",
  looking_for: "Man", looking_min_age: "25", looking_max_age: "45",
  relationship_goals: ["casual", "hacker"], role: "admin", is_deleted: true,
};
const r = cleanProfile(good, { storageBase: base });
t("valid profile has no errors", r.errors.length === 0);
t("country upper-cased", r.data.country === "US");
t("age number", r.data.age === 29);
t("duplicate photos removed", r.data.photos.length === 2);
t("interests split and deduped", r.data.interests.join() === "Music,Hiking");
t("tattoo Yes -> true", r.data.tattoo === true);
t("unknown goal dropped", r.data.relationship_goals.join() === "casual");
t("extra fields dropped", !("role" in r.data) && !("is_deleted" in r.data));

const bad = (patch) => cleanProfile({ ...good, ...patch }, { storageBase: base }).errors;
t("under 18 rejected", bad({ age: 17 }).length > 0);
t("missing name rejected", bad({ display_name: "" }).length > 0);
t("bad username chars rejected", bad({ display_name: "Kate <3" }).length > 0);
t("bad country rejected", bad({ country: "NG" }).length > 0);
t("outside photo rejected", bad({ image_url: "https://evil.com/x.jpg" }).length > 0);
t("outside gallery photo rejected", bad({ photos: ["https://evil.com/x.jpg"] }).length > 0);
t("min age > max rejected", bad({ looking_min_age: 50, looking_max_age: 30 }).length > 0);
t("bad gender rejected", bad({ gender: "Robot" }).length > 0);
t("missing bio rejected", bad({ bio: "" }).length > 0);
t("missing city rejected", bad({ city: "" }).length > 0);
t("no storage base rejects photos", cleanProfile(good).errors.length > 0);

t("username ok", validUsername("anna.b-22"));
t("username too short", !validUsername("ab"));
t("username lookalike host rejected", !isAllowedPhotoUrl(`${base}.evil.com/storage/v1/object/public/x.jpg`, base));
const p = cleanPrivatePhotos([ph(5), "https://evil.com/a.jpg"], { storageBase: base });
t("private outside photo rejected", p.errors.length === 1);
t("private photos non-array ok", cleanPrivatePhotos(null, { storageBase: base }).photos.length === 0);

console.log(`profileDraft: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);

// ---- review note (send back) ----
{
  const { buildReviewNote } = await import("../src/lib/profileDraft.js");
  const eq = (name, got, want) => {
    if (got === want) console.log("review note ok:", name);
    else { console.log("FAIL review note:", name, JSON.stringify(got)); process.exitCode = 1; }
  };
  eq("nothing", buildReviewNote([], "  "), null);
  eq("reasons only", buildReviewNote(["photos", "bio"]), "Needs changes: Photos, Bio or about text.");
  eq("note only", buildReviewNote(undefined, "Use a clearer photo"), "Use a clearer photo");
  eq("both", buildReviewNote(["username"], "Too similar to Anna"), "Needs changes: Username.\nToo similar to Anna");
  eq("unknown and duplicate reasons dropped", buildReviewNote(["x", "copy", "copy"]), "Needs changes: Looks copied or duplicate.");
}

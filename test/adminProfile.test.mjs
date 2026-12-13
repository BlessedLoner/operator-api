import { cleanProfile, cleanPrivatePhotos } from "../src/lib/profileDraft.js";
let pass = 0, fail = 0;
const t = (n, ok) => { ok ? pass++ : (fail++, console.log("FAIL", n)); };
const base = "https://x.supabase.co";
const own = (f) => `${base}/storage/v1/object/public/b/${f}`;
const old = {
  display_name: "Old Name", gender: "female", country: "US", state: "Texas", city: "Austin",
  age: 25, height: 100, image_url: "https://elsewhere.com/a.jpg",
  photos: ["https://elsewhere.com/b.jpg"], bio: null, about: "x".repeat(2500),
};
const same = { ...old, photos: [...old.photos] };

let r = cleanProfile(same, { storageBase: base, keep: old });
t("unchanged legacy profile saves", r.errors.length === 0);
t("long about kept whole", r.data.about.length === 2500);

r = cleanProfile(same, { storageBase: base });
t("same values rejected for a new profile", r.errors.length >= 4);

r = cleanProfile({ ...same, display_name: "New Name" }, { storageBase: base, keep: old });
t("changed bad username rejected", r.errors.some((e) => e.includes("Username")));

r = cleanProfile({ ...same, image_url: "https://other.com/c.jpg" }, { storageBase: base, keep: old });
t("new outside photo link rejected", r.errors.some((e) => e.includes("Main photo")));

r = cleanProfile({ ...same, image_url: own("c.jpg"), photos: [...old.photos, own("d.jpg")] }, { storageBase: base, keep: old });
t("uploaded photos added to legacy", r.errors.length === 0);

r = cleanProfile({ ...same, gender: "Robot" }, { storageBase: base, keep: old });
t("changed bad gender rejected", r.errors.some((e) => e.includes("gender")));

r = cleanProfile({ ...same, age: 17 }, { storageBase: base, keep: { ...old, age: 17 } });
t("under 18 never allowed", r.errors.some((e) => e.includes("Age")));

r = cleanProfile({ ...same, marital_status: "Single", looking_for: "Man", looking_min_age: 30, looking_max_age: 45, relationship_goals: ["casual", "bad"] }, { storageBase: base, keep: old });
t("new fields saved", r.errors.length === 0 && r.data.marital_status === "Single" && r.data.relationship_goals.join() === "casual");

let p = cleanPrivatePhotos(["https://old.com/1.jpg", own("2.jpg")], { storageBase: base, keep: ["https://old.com/1.jpg"] });
t("legacy private photo kept", p.errors.length === 0 && p.photos.length === 2);
p = cleanPrivatePhotos(["https://new.com/1.jpg"], { storageBase: base, keep: [] });
t("new outside private photo rejected", p.errors.length === 1);

console.log(`adminProfile: ${pass} passed, ${fail} failed`);
if (fail) process.exit(1);

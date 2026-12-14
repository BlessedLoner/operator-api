// ==========================================
// PROFILE STUDIO: validate and clean a submitted profile
// ==========================================
// Only the fields listed here can be saved; anything else is dropped.
// Returns { data, errors } where errors is a list of plain messages.

export const COUNTRIES = ["US", "GB", "CA", "AU", "ZA"];
export const GENDERS = ["Female", "Male", "Non-binary"];
export const LOOKING_FOR = ["Woman", "Man", "Non-binary", "Any"];
export const RELATIONSHIP_GOALS = ["longterm", "casual", "marriage"];
export const PHOTO_EXTENSIONS = ["jpg", "jpeg", "png", "webp"];

const TEXT_LIMITS = {
  display_name: 30,
  name: 60,
  bio: 300,
  about: 2000,
  state: 80,
  city: 80,
  body_type: 40,
  hair_color: 40,
  eye_color: 40,
  relationship: 60,
  marital_status: 40,
  transportation: 40,
  gender: 20,
  looking_for: 20,
};

const MAX_PHOTOS = 12;
const MAX_PRIVATE_PHOTOS = 20;
const MAX_INTERESTS = 20;

const str = (v) => (typeof v === "string" ? v.trim() : v == null ? "" : String(v).trim());

function toInt(v) {
  if (v === "" || v == null) return null;
  const n = Number(v);
  return Number.isFinite(n) ? Math.round(n) : NaN;
}

function toNum(v) {
  if (v === "" || v == null) return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : NaN;
}

function toBool(v) {
  if (typeof v === "boolean") return v;
  if (v === "Yes" || v === "yes" || v === "true") return true;
  return false;
}

// Usernames: letters, numbers, _ . - only, 3-30 characters
export function validUsername(name) {
  return /^[A-Za-z0-9_.-]{3,30}$/.test(String(name || ""));
}

// Only https links to our own Supabase storage are accepted as photos
export function isAllowedPhotoUrl(url, storageBase) {
  if (typeof url !== "string" || !storageBase) return false;
  return url.startsWith(`${storageBase}/storage/v1/object/public/`);
}

// `keep` (optional): the profile as it is now. When editing an existing
// profile, values left unchanged are accepted even if they predate these
// rules (old usernames, outside photo links, long text and so on).
export function cleanProfile(input, { storageBase, keep } = {}) {
  const src = input && typeof input === "object" ? input : {};
  const errors = [];
  const data = {};
  const old = keep && typeof keep === "object" ? keep : null;
  const same = (key, value) => !!old && (old[key] ?? null) === (value ?? null);

  for (const [key, limit] of Object.entries(TEXT_LIMITS)) {
    const v = str(src[key]);
    if (old && v && v === str(old[key])) {
      data[key] = v; // unchanged: keep as is
      continue;
    }
    if (v.length > limit) errors.push(`${key.replace(/_/g, " ")} is too long (max ${limit}).`);
    data[key] = v ? v.slice(0, limit) : null;
  }

  if (!data.display_name) errors.push("Username is required.");
  else if (!validUsername(data.display_name) && !same("display_name", data.display_name)) {
    errors.push("Username can use letters, numbers, _ . - only (3-30 characters).");
  }

  if (data.gender && !GENDERS.includes(data.gender) && !same("gender", data.gender)) {
    errors.push("Choose a valid gender.");
  }
  if (
    data.looking_for && !LOOKING_FOR.includes(data.looking_for) &&
    !same("looking_for", data.looking_for)
  ) {
    errors.push("Choose a valid 'looking for'.");
  }

  const country = str(src.country).toUpperCase();
  if (!COUNTRIES.includes(country) && !(old && str(old.country).toUpperCase() === country && country)) {
    errors.push("Choose a country.");
  }
  data.country = country || null;
  if (!data.state && !(old && !old.state)) errors.push("Choose a state.");
  if (!data.city && !(old && !old.city)) errors.push("Choose a city.");

  data.age = toInt(src.age);
  if (
    (data.age === null || Number.isNaN(data.age) || data.age < 18 || data.age > 99) &&
    !(Number.isFinite(data.age) && data.age >= 18 && same("age", data.age))
  ) {
    errors.push("Age must be between 18 and 99.");
  }

  data.height = toInt(src.height);
  if (
    (Number.isNaN(data.height) || (data.height !== null && (data.height < 48 || data.height > 96))) &&
    !same("height", data.height)
  ) {
    errors.push("Choose a valid height.");
  }

  data.looking_min_age = toInt(src.looking_min_age);
  data.looking_max_age = toInt(src.looking_max_age);
  for (const k of ["looking_min_age", "looking_max_age"]) {
    if (Number.isNaN(data[k]) || (data[k] !== null && (data[k] < 18 || data[k] > 99))) {
      errors.push("Preferred ages must be between 18 and 99.");
      break;
    }
  }
  if (
    data.looking_min_age && data.looking_max_age &&
    data.looking_min_age > data.looking_max_age
  ) {
    errors.push("Preferred minimum age is higher than the maximum.");
  }

  data.location_latitude = toNum(src.location_latitude);
  data.location_longitude = toNum(src.location_longitude);
  if (Number.isNaN(data.location_latitude) || Number.isNaN(data.location_longitude)) {
    errors.push("Location coordinates are invalid.");
  }

  data.tattoo = toBool(src.tattoo);
  data.piercing = toBool(src.piercing);
  data.smoker = toBool(src.smoker);

  const interests = Array.isArray(src.interests)
    ? src.interests
    : str(src.interests).split(",");
  data.interests = [...new Set(interests.map(str).filter(Boolean))]
    .slice(0, MAX_INTERESTS)
    .map((i) => i.slice(0, 40));
  if (!data.interests.length) data.interests = null;

  const goals = Array.isArray(src.relationship_goals) ? src.relationship_goals : [];
  data.relationship_goals = goals.filter((g) => RELATIONSHIP_GOALS.includes(g));
  if (!data.relationship_goals.length) data.relationship_goals = null;

  // Photos
  const oldPhotos = new Set(Array.isArray(old?.photos) ? old.photos : []);
  data.image_url = str(src.image_url) || null;
  if (!data.image_url) {
    if (!(old && !old.image_url)) errors.push("Add a main photo.");
  } else if (!isAllowedPhotoUrl(data.image_url, storageBase) && !same("image_url", data.image_url)) {
    errors.push("Main photo must be uploaded, not linked from another site.");
  }

  const photos = Array.isArray(src.photos) ? src.photos.map(str).filter(Boolean) : [];
  if (photos.length > MAX_PHOTOS && !(old && photos.length <= oldPhotos.size)) {
    errors.push(`At most ${MAX_PHOTOS} gallery photos.`);
  }
  if (photos.some((u) => !isAllowedPhotoUrl(u, storageBase) && !oldPhotos.has(u))) {
    errors.push("Gallery photos must be uploaded, not linked from another site.");
  }
  const galleryCap = old ? Math.max(MAX_PHOTOS, oldPhotos.size) : MAX_PHOTOS;
  data.photos = photos.length ? [...new Set(photos)].slice(0, galleryCap) : null;

  if (!data.bio && !(old && !old.bio)) errors.push("Add a short bio.");

  return { data, errors };
}

// `keep` (optional): the profile's current private photo links, which
// stay allowed even if they predate the upload-only rule.
export function cleanPrivatePhotos(input, { storageBase, keep } = {}) {
  const list = Array.isArray(input) ? input.map(str).filter(Boolean) : [];
  const old = new Set(Array.isArray(keep) ? keep : []);
  const cap = Math.max(MAX_PRIVATE_PHOTOS, old.size);
  const errors = [];
  if (list.length > cap) errors.push(`At most ${MAX_PRIVATE_PHOTOS} private photos.`);
  if (list.some((u) => !isAllowedPhotoUrl(u, storageBase) && !old.has(u))) {
    errors.push("Private photos must be uploaded, not linked from another site.");
  }
  return { photos: [...new Set(list)].slice(0, cap), errors };
}

// Quick reasons a supervisor can tick when sending a profile back
export const REJECT_REASONS = {
  photos: "Photos",
  bio: "Bio or about text",
  username: "Username",
  location: "Location",
  details: "Age or details",
  copy: "Looks copied or duplicate",
};

// Builds the note the creator sees: the ticked reasons, then any text.
// Both are optional; returns null when there is nothing to say.
export function buildReviewNote(reasons, note) {
  const keys = Array.isArray(reasons) ? reasons : [];
  const labels = [...new Set(keys)]
    .filter((k) => Object.prototype.hasOwnProperty.call(REJECT_REASONS, k))
    .map((k) => REJECT_REASONS[k]);
  const text = String(note || "").trim().slice(0, 1000);
  const parts = [];
  if (labels.length) parts.push(`Needs changes: ${labels.join(", ")}.`);
  if (text) parts.push(text);
  return parts.length ? parts.join("\n") : null;
}

import { getStore } from "@netlify/blobs";
import { createHmac, createHash, randomBytes, randomInt, timingSafeEqual } from "node:crypto";

const ADMIN_PASSWORD = "08b21a0556";
let secret;
const reply = (body, status = 200) => Response.json(body, { status, headers: { "cache-control": "no-store" } });
const fail = (msg, status = 400) => reply({ error: msg }, status);
const same = (a, b) => timingSafeEqual(...[a, b].map((s) => createHash("sha256").update(String(s)).digest()));
const sign = (data) => createHmac("sha256", secret).update(data).digest("base64url");
const token = (sub, role) => {
  const d = Buffer.from(JSON.stringify({ sub, role, exp: Date.now() + 3600e3 })).toString("base64url");
  return d + "." + sign(d);
};
const session = (req, role) => {
  const [d, s] = (req.headers.get("authorization") || "").replace("Bearer ", "").split(".");
  if (!d || !s || !same(s, sign(d))) return null;
  const v = JSON.parse(Buffer.from(d, "base64url"));
  return v.exp > Date.now() && v.role === role ? v : null;
};
// Uniform random derangement: reshuffle until nobody draws themselves.
function draw(ids) {
  let p;
  do {
    p = [...ids];
    for (let i = p.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [p[i], p[j]] = [p[j], p[i]];
    }
  } while (p.some((x, i) => x === ids[i]));
  return Object.fromEntries(ids.map((id, i) => [id, p[i]]));
}

export default async (req) => {
  if (req.method !== "POST") return fail("Not allowed", 405);
  const b = await req.json().catch(() => ({}));
  const db = getStore({ name: "santa", consistency: "strong" });
  if (!secret) {
    await db.set("secret", randomBytes(32).toString("hex"), { onlyIfNew: true });
    secret = await db.get("secret");
  }
  // Once a draw exists it carries its own copy of the people, so it can never drift.
  const done = await db.get("draw", { type: "json" });
  const people = done?.people || (await db.get("people", { type: "json" })) || {};

  if (b.action === "register" || b.action === "login") {
    const id = String(b.empId || "").trim().toUpperCase();
    const me = Object.hasOwn(people, id) ? people[id] : null;
    if (!me) return fail("That Emp ID isn't on the list. Check with the admin.");
    const key = "code:" + id, hash = (c) => createHmac("sha256", secret).update(id + ":" + c).digest("hex");
    if (b.action === "register") {
      const code = String(randomInt(100000)).padStart(5, "0");
      const r = await db.setJSON(key, { code, hash: hash(code), tries: 0 }, { onlyIfNew: true });
      return r.modified ? reply({ code }) : fail("This Emp ID is already registered. Log in, or ask the admin to reset your code.");
    }
    const found = await db.getWithMetadata(key, { type: "json" });
    if (!found) return fail("Register first to get your access code");
    const a = found.data;
    if (a.tries >= 5) return fail("Too many wrong tries. Ask the admin to reset your code.");
    const ok = same(a.hash, hash(String(b.code || "").trim()));
    // Conditional write stops parallel guesses from getting around the 5-try limit.
    const w = await db.setJSON(key, { ...a, tries: ok ? 0 : a.tries + 1 }, { onlyIfMatch: found.etag });
    if (!w.modified) return fail("Please try again");
    return ok ? reply({ token: token(id, "emp"), name: me.name }) : fail("Wrong access code");
  }
  if (b.action === "reveal") {
    const s = session(req, "emp");
    if (!s) return fail("Please log in again", 401);
    if (!done) return fail("The draw hasn't happened yet. Check back soon.");
    const id = done.pairs[s.sub];
    if (!id) return fail("You're not in this draw. Ask the admin.");
    return reply({ empId: id, name: people[id].name, gender: people[id].gender });
  }
  if (b.action === "adminLogin") {
    await new Promise((r) => setTimeout(r, 1000));
    return same(b.password, ADMIN_PASSWORD) ? reply({ token: token("admin", "admin") }) : fail("Wrong password", 401);
  }
  if (!session(req, "admin")) return fail("Please log in again", 401);

  if (b.action === "upload") {
    if (done) return fail("Names are already drawn, so the list is locked");
    const next = {};
    for (const [i, r] of (b.rows || []).entries()) {
      const id = String(r.empId || "").trim().toUpperCase(), name = String(r.name || "").trim();
      const g = String(r.gender || "").trim().toUpperCase()[0], manager = String(r.manager || "").trim();
      if (!id || !name || !"MF".includes(g || "?") || !manager || Object.hasOwn(next, id))
        return fail(`Row ${i + 2}: missing or invalid value, or duplicate Emp ID`);
      next[id] = { name, gender: g, manager };
    }
    if (Object.keys(next).length < 2) return fail("Upload at least 2 employees");
    await db.setJSON("people", next);
  } else if (b.action === "draw") {
    const ids = Object.keys(people);
    if (!done && ids.length < 2) return fail("Upload employees first");
    if (!done) await db.setJSON("draw", { people, pairs: draw(ids), at: new Date().toISOString() }, { onlyIfNew: true });
  } else if (b.action === "reset") {
    await db.delete("code:" + String(b.empId));
  } else if (b.action === "resetDraw") {
    await db.delete("draw");
  } else if (b.action === "resetAll") {
    const { blobs } = await db.list({ prefix: "code:" });
    await Promise.all([...blobs.map((x) => x.key), "draw", "people"].map((k) => db.delete(k)));
  } else if (b.action !== "list") return fail("Unknown action");

  const d = await db.get("draw", { type: "json" });
  const all = d?.people || (await db.get("people", { type: "json" })) || {};
  const registered = new Set((await db.list({ prefix: "code:" })).blobs.map((x) => x.key.slice(5)));
  const codes = Object.fromEntries(await Promise.all([...registered].map(async (id) => [id, (await db.get("code:" + id, { type: "json" }))?.code])));
  return reply({
    drawn: !!d,
    rows: Object.entries(all).map(([id, p]) => ({ empId: id, ...p, registered: registered.has(id), code: codes[id] || "", to: d ? `${all[d.pairs[id]].name} (${d.pairs[id]})` : "" })),
  });
};
export const config = { path: "/api" };

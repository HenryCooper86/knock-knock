// The canvas shows the network as a network diagram that can be changed:
// devices as pictures with their name under them, groups as dashed frames
// around them, the server apart in its cloud, and an arrow for every door a
// rule opens.
// Things can be drawn before they exist. Those are the plan, which is a file on
// this computer that nobody signs. Making a planned thing real is always one of
// the ordinary signed changes, shown first and confirmed like anywhere else.
//
// The first half of this file knows nothing about networks: it lays boxes
// out, draws lines between them and follows the pointer. The second half says
// what the boxes and lines mean.

const CW = 96, CH = 80, PAD = 10, HEAD = 34, GAP = 4, ROOM = 28;
// A device's picture is a square of PL. A group's name stands above its frame, which starts LIFT lower.
const PL = 36, LIFT = 20, LEAST = 156;
const CLOUD = "M33 112H137a27 27 0 0 0 4.500-53.600a36 36 0 0 0-65.700-18a24.300 24.300 0 0 0-39.600 12.600a29.700 29.700 0 0 0-1.800 59z";
const LOOKS = [["laptop", "Laptop", "devices"], ["phone", "Phone", "phone"], ["computer", "Desktop computer", "computer"], ["server", "Server", "servers"], ["storage", "Storage, such as a NAS", "storage"], ["tv", "TV or media box", "tv"], ["printer", "Print server", "printer"]];
const lookIcon = (look) => LOOKS.find(([v]) => v === look)?.[2] ?? "devices";
// Short names for what a door opens, for the label on its line.
const WHATS = [["any", "everything"], ["tcp/443,tcp/80", "websites"], ["tcp/53,udp/53", "DNS"], ["tcp/22", "SSH"], ["tcp/3389", "remote desktop"], ["tcp/445", "file sharing"], ["tcp/631,tcp/9100", "printing"], ["tcp/631", "printing"], ["icmp", "ping"]];
const squash = (s) => (s ?? "").replace(/\s/g, "").split(",").filter(Boolean).sort().join();
function shortWhat(what) {
  const left = new Set(squash(what).split(",")), out = [];
  for (const [set, text] of WHATS) {
    const need = set.split(",");
    if (need.every((x) => left.has(x))) { out.push(text); need.forEach((x) => left.delete(x)); }
  }
  return [...out, ...left].filter(Boolean).join(", ");
}
const clip = (s, n) => (s.length > n ? s.slice(0, n - 1) + "…" : s);
const list = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
const hue = (name) => "hue" + ([...name].reduce((n, c) => (n * 31 + c.charCodeAt(0)) >>> 0, 7) % 6);
const inside = (b, p) => p.x >= b.x && p.x <= b.x + b.w && p.y >= b.y && p.y <= b.y + b.h;
const middle = (b) => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 });
// Where the line from the middle of b towards p leaves b.
function edgeOf(b, p) {
  const c = middle(b), dx = p.x - c.x, dy = p.y - c.y;
  if (!dx && !dy) return c;
  const t = Math.min(dx ? b.w / 2 / Math.abs(dx) : Infinity, dy ? b.h / 2 / Math.abs(dy) : Infinity);
  return { x: c.x + dx * t, y: c.y + dy * t };
}
const N = (n) => n.toFixed(1);
const plateOf = (b) => ({ x: b.x + b.w / 2 - PL / 2 - 3, y: b.y + 1, w: PL + 6, h: PL + 6 });
const frameOf = (b) => ({ ...b, y: b.y + LIFT, h: b.h - LIFT });
// heart is the point of a box that lines aim at: a device's picture, the middle of a frame.
const heart = (b) => middle(b.t.kind === "group" ? frameOf(b) : b.t.kind === "server" ? b : plateOf(b));
// rimOf says where a line from b towards p leaves b. A device's name stands
// under its picture, so a line that leaves downwards starts under the name.
function rimOf(b, p) {
  if (b.t.kind === "group") return edgeOf(frameOf(b), p);
  if (b.t.kind === "server") return edgeOf(b, p);
  const pl = plateOf(b), c = middle(pl), q = edgeOf(pl, p);
  if (p.y > c.y && q.y >= pl.y + pl.h - 0.5) { const t = (b.y + b.h - c.y) / (p.y - c.y); return { x: c.x + (p.x - c.x) * Math.min(1, t), y: c.y + (p.y - c.y) * Math.min(1, t) }; }
  return q;
}

export function makeCanvas(k) {
  const { h, svg, icon, shapes, api, say, ask, sure, next, run, actions, cancel, problem, form, field, choose, steps, lede, command, changes, plural, when, SERVICES, whatText, whoText, readRules, showGroups } = k;
  const dialog = document.getElementById("dialog");

  let plan = null; // as it is saved, plus what was changed since
  let trial = null, tried = ""; // what the rules would do, and for which rules that was asked
  let at = { x: 60, y: 50, z: 1 }, placed = false; // where the board is looking
  let picked = null; // the key of what is selected
  let letIn = null; // the planned device for which a code was just typed here, and the name it came in with
  let drag = null; // what the pointer is doing
  let tool = null; // { from } while two clicks draw a door
  let boxes = new Map(), M = null; // the last layout and model
  let queue = Promise.resolve(), timer, unsaved = false;
  const undone = [], redone = [];

  // --- The plan and the rules -------------------------------------------------

  const st = () => k.state();
  const building = () => st().planning; // nothing exists yet
  const newID = () => Math.random().toString(36).slice(2, 10).padEnd(8, "0");
  const lineOf = (r) => (r.check ? `check ${r.not ? "not " : ""}${r.from} -> ${r.to}${r.what ? ": " + r.what : ""}` : `allow ${r.from} -> ${r.to}: ${r.what}${r.until ? " until " + r.until : ""}`) + (r.note ? "   # " + r.note : "");
  const norm = (r) => [r.check ? (r.not ? "never" : "always") : "allow", list(r.from).join(), list(r.to).join(), squash(r.what), r.until ?? "", r.note ?? ""].join("|");
  const parse = (text) => readRules(text).filter((r) => !r.raw && !r.need);
  // A requirement is not a door, so it is not drawn. It still counts as a
  // change, is renamed with its group and is listed before signing.
  const needsOf = (text) => readRules(text).filter((r) => r.need).map((r) => ["need", r.who, r.what.replace(/\s+/g, " "), r.note].join("|"));
  const needWho = (line) => line.split("#")[0].trim().match(/^require\s+([^:]+?)\s*:/)?.[1];

  const linesOf = (text) => text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  // based notes which rules the unsigned edits were made on. If the rules in
  // force are others now, because someone signed a change elsewhere, the edits
  // are made again on those: what was taken out is taken out, what was added
  // is added. Signing an old copy would silently undo the other change.
  function based() {
    if (building()) return;
    const raw = k.rules.raw(), live = st().policy;
    if (raw === undefined) return void (plan.base = null);
    if (plan.base == null) return void (plan.base = live);
    if (plan.base === live) return;
    const base = new Set(linesOf(plan.base)), mine = new Set(linesOf(raw));
    const kept = live.replace(/\n*$/, "").split("\n").filter((l) => !base.has(l.trim()) || mine.has(l.trim())), have = new Set(kept.map((l) => l.trim()));
    const added = linesOf(raw).filter((l) => !base.has(l) && !have.has(l));
    plan.base = live;
    k.rules.set([...kept, ...added].join("\n").replace(/^\n+/, "") + "\n", true);
    const u = unsigned();
    if (u.added + u.removed) say("The rules in force were changed somewhere else. Your unsigned changes are now made on the new rules. Look at them again before you sign.", true);
  }
  function save() {
    based();
    unsaved = true;
    clearTimeout(timer);
    timer = setTimeout(() => {
      unsaved = false;
      // What is sent is the plan as it is when its turn comes, with the
      // version that the save before it was given.
      queue = queue.then(() => api("plan-save", { ...plan, draft: k.rules.raw() ?? null })).then((v) => { plan.rev = v.rev; }, (e) => say(e.message, true));
    }, 250);
  }
  // mark remembers the drawing as it is, before a change, so that it can be undone.
  const snap = () => JSON.stringify({ plan: { ...plan, rev: 0 }, draft: k.rules.raw() ?? null });
  function mark() {
    undone.push(snap());
    if (undone.length > 60) undone.shift();
    redone.length = 0;
  }
  function back(from, to) {
    if (!from.length) return;
    to.push(snap());
    const v = JSON.parse(from.pop());
    plan = { ...v.plan, rev: plan.rev };
    k.rules.set(v.draft ?? undefined);
    picked = null;
    changed();
  }
  // changed is called after anything in the plan or the rules was changed here.
  function changed() {
    tidy();
    save();
    sync();
  }

  const plannedNames = () => new Set(plan.things.map((t) => t.name));
  // A rule waits while there is no network, or while it names something planned.
  const waits = (r) => building() || [...list(r.from), ...list(r.to)].some((x) => plannedNames().has(x));
  const liveSet = () => new Set(parse(st().policy ?? "").map(norm));
  const liveNeeds = () => new Set(needsOf(st().policy ?? ""));
  // unsigned counts the doors and promises that differ from the rules in force.
  function unsigned() {
    if (k.rules.raw() === undefined || building()) return { added: 0, removed: 0 };
    const now = new Set([...parse(k.rules.get()).map(norm), ...needsOf(k.rules.get())]), live = new Set([...liveSet(), ...liveNeeds()]);
    return { added: [...now].filter((x) => !live.has(x)).length, removed: [...live].filter((x) => !now.has(x)).length };
  }
  // tidy drops a draft that says the same as the rules in force.
  function tidy() {
    const u = unsigned();
    if (k.rules.raw() !== undefined && !building() && !u.added && !u.removed) { k.rules.set(undefined, true); plan.base = null; }
  }
  // records lists every door and promise drawn, with where its line is kept.
  function records() {
    const live = liveSet();
    return [...parse(k.rules.get()).map((r) => ({ ...r, src: "rules", fresh: !live.has(norm(r)) })),
      ...plan.held.flatMap((line, i) => parse(line).map((r) => ({ ...r, i, src: "held" })))];
  }
  const fullText = () => k.rules.get().replace(/\n*$/, "\n") + plan.held.join("\n");
  // put replaces line i of the rules or of the held lines by some lines, or none.
  function put(src, i, lines) {
    if (src === "held") return plan.held.splice(i, 1, ...lines);
    const all = k.rules.get().split("\n");
    all.splice(i, 1, ...lines);
    k.rules.set(all.join("\n"), true);
  }
  function addLine(r) {
    if (records().some((x) => norm(x) === norm(r))) return;
    if (waits(r)) plan.held.push(lineOf(r));
    else k.rules.set(k.rules.get().replace(/\n*$/, k.rules.get().trim() ? "\n" : "") + lineOf(r) + "\n", true);
  }
  // only makes a rule that names several on a side into one rule for each
  // pair, so that one line on the canvas is one line of text. It returns the
  // index of the pair's own line.
  function only(e) {
    const r = e.rec, from = list(r.from), to = list(r.to);
    if (from.length * to.length === 1) return r.i;
    put(r.src, r.i, from.flatMap((f) => to.map((t) => lineOf({ ...r, from: f, to: t }))));
    return r.i + from.indexOf(e.f) * to.length + to.indexOf(e.t);
  }
  // rename changes a name wherever a rule that waits uses it.
  function renameIn(lines, old, now) {
    return lines.map((line) => {
      const [rule, ...note] = line.split("#");
      const r = parse(rule)[0];
      if (needWho(line) === old) return line.replace(/^(\s*require\s+)[^:]+?(\s*:)/, (_, a, b) => a + now + b);
      if (!r) return line;
      const swap = (s) => list(s).map((x) => (x === old ? now : x)).join(", ");
      return lineOf({ ...r, from: swap(r.from), to: swap(r.to), note: note.join("#").trim() });
    });
  }

  // settle brings the plan in line with what has become real since.
  function settle() {
    const s = st();
    let touched = false;
    const before = JSON.stringify(plan);
    for (const t of [...plan.things]) {
      if (t.kind === "device") {
        // A name proves nothing: whoever joins chooses it. What says that a
        // device is the one drawn is the link made for it, the code typed
        // for it here, or the admin (see same). Then it may call itself
        // anything, except what something else on the canvas is called.
        const d = (t.invite && cameWith(t.invite)) || (letIn?.id === t.id && s.devices.find((x) => x.name === letIn.name && !x.guest));
        if (d) {
          if (letIn?.id === t.id) letIn = null;
          if (d.name !== t.name && plan.things.some((x) => x !== t && x.name === d.name)) continue;
          if (d.name !== t.name) rename(t, d.name);
          join(t, d);
        } else if (t.invite && !s.invites.some((i) => i.id === t.invite)) t.invite = "";
      } else if (s.routes.some((r) => r.name === t.name)) {
        if (plan.places["p:" + t.id]) plan.places["r:" + t.name] = plan.places["p:" + t.id];
        drop(t);
      }
    }
    for (const [id, want] of Object.entries(plan.wants)) {
      const d = s.devices.find((x) => x.id === id);
      if (!d || want.every((g) => (d.groups ?? []).includes(g))) delete plan.wants[id];
    }
    // Rules that waited for something that is real now can be signed.
    if (!building()) {
      const ready = plan.held.filter((line) => parse(line).every((r) => !waits(r)));
      if (ready.length) {
        plan.held = plan.held.filter((line) => !ready.includes(line));
        for (const line of ready) for (const r of parse(line)) addLine(r);
        touched = true;
      }
    }
    if (touched || JSON.stringify(plan) !== before) save();
  }
  // how says how each device came in: who signed the newest entry that added
  // a device of that name. It comes from the log, not from the device.
  function how(name) {
    return k.events().list.find((e) => e.kind === "device" && e.about === name)?.by ?? "";
  }
  const cameWith = (invite) => st().devices.find((d) => !d.guest && how(d.name) === "invite " + invite);
  // same finds the device that has the name of a planned one and is not known
  // to be it. The admin has to say that it is.
  const same = (t) => st().devices.find((d) => d.name === t.name);
  // join makes a planned device the real one: its place, its picture and the
  // groups it was drawn in.
  function join(t, d) {
    if (plan.places["p:" + t.id]) plan.places["d:" + d.id] = plan.places["p:" + t.id];
    if (t.look) plan.looks[d.id] = t.look;
    const missing = t.groups.filter((g) => !(d.groups ?? []).includes(g));
    if (missing.length) plan.wants[d.id] = [...new Set([...(d.groups ?? []), ...t.groups])];
    drop(t);
  }
  function drop(t) {
    plan.things = plan.things.filter((x) => x !== t);
    delete plan.places["p:" + t.id];
  }
  function rename(t, name) {
    plan.held = renameIn(plan.held, t.name, name);
    for (const x of plan.things) if (x.via === t.name) x.via = name;
    t.name = name;
  }

  // ask the program what the rules would do if everything drawn were real.
  function tryRules() {
    const s = st(), text = fullText(), key = JSON.stringify([text, plan.things, s.head]);
    if (key === tried) return;
    tried = key;
    if (!building() && !plan.things.length && !plan.held.length && k.rules.raw() === undefined) {
      trial = { problems: [], notes: [], access: s.access, checks: s.checks };
      return;
    }
    api("plan-try", { rules: text, things: plan.things }).then((v) => { if (key === tried) { trial = v; draw(); } },
      (e) => { if (key === tried) { trial = { problems: [e.message], notes: [], access: null, checks: [] }; draw(); } });
  }

  // --- What is on the board ---------------------------------------------------

  // model lists every thing to draw: devices, networks and exits, real and
  // planned, the groups around them, and the doors and promises between them.
  function model() {
    const s = st(), things = [];
    for (const d of s.devices) things.push({ key: "d:" + d.id, kind: "device", name: d.name, real: d, groups: d.guest ? [] : d.groups ?? [], look: d.guest ? "guest" : plan.looks[d.id] ?? "laptop", guestOf: d.guest_of });
    for (const t of plan.things) if (t.kind === "device") things.push({ key: "p:" + t.id, kind: "device", name: t.name, plan: t, groups: t.groups, look: t.look || "laptop" });
    for (const r of s.routes) things.push({ key: "r:" + r.name, kind: r.exit ? "exit" : "network", name: r.name, real: r, via: r.via, prefix: r.prefix });
    for (const t of plan.things) if (t.kind !== "device") things.push({ key: "p:" + t.id, kind: t.kind, name: t.name, plan: t, via: t.via, prefix: t.prefix });
    const recs = records(), names = new Map(things.map((t) => [t.name, t]));
    const groups = new Set([...plan.groups, ...things.flatMap((t) => t.groups ?? []), ...s.invites.flatMap((i) => i.groups ?? [])]);
    let all = "all" in plan.places;
    for (const r of recs) for (const x of [...list(r.from), ...list(r.to)]) { if (x.startsWith("@")) groups.add(x.slice(1)); if (x === "*") all = true; }
    const zones = [...groups].sort().map((g) => ({ key: "g:" + g, kind: "group", name: g, members: things.filter((t) => t.groups?.[0] === g), also: things.filter((t) => t.groups?.slice(1).includes(g)) }));
    const free = things.filter((t) => !t.groups?.length);
    if (all) free.push({ key: "all", kind: "all", name: "*" });
    // The server is no part of the plan: it is drawn so that the picture is whole.
    if (things.length + zones.length + free.length > 0) free.push({ key: "srv", kind: "server", name: "the server" });
    const keyOf = (x) => (x === "*" ? "all" : x.startsWith("@") ? "g:" + x.slice(1) : names.get(x)?.key);
    const doors = [], lost = [];
    let nth = 0;
    recs.forEach((rec, n) => {
      const number = rec.check ? nth++ : -1;
      for (const f of list(rec.from)) for (const t of list(rec.to)) {
        const a = keyOf(f), b = keyOf(t);
        if (a && b) doors.push({ key: `e:${n}:${f}:${t}`, rec, f, t, a, b, number });
        else lost.push({ rec, name: a ? t : f });
      }
    });
    return { things, zones, free, doors, lost, recs, byKey: new Map([...things, ...zones, ...free].map((t) => [t.key, t])) };
  }

  function sizeOf(t) {
    if (t.kind === "server") return { w: 168, h: 102 };
    if (t.kind !== "group") return { w: CW, h: CH };
    const n = t.members.length, cols = n <= 3 ? Math.max(1, n) : n <= 8 ? Math.ceil(n / 2) : 4, rows = Math.max(1, Math.ceil(n / cols));
    return { w: Math.max(LEAST, cols * CW + (cols - 1) * GAP + 2 * PAD), h: HEAD + rows * CH + (rows - 1) * GAP + PAD + (t.also.length ? 18 : 0), cols };
  }
  // freeSpot finds room for a box that has no place yet, next to what is there.
  // Groups keep room between them for the doors and what they say.
  function freeSpot(w, h, taken, near, group) {
    const gx = near ? ROOM : group ? 150 : 60, gy = near ? ROOM : group ? 110 : 60;
    const hits = (x, y) => taken.some((b) => x < b.x + b.w + gx && x + w + gx > b.x && y < b.y + b.h + gy && y + h + gy > b.y);
    const x0 = near ? near.x : 60, y0 = near ? near.y + near.h + 52 : 60, wide = Math.max(680, board.getBoundingClientRect().width - 40);
    for (let y = y0; y < y0 + 6000; y += 40) for (let x = x0; x === x0 || x + w <= wide; x += 40) if (!hits(x, y)) return [x, y];
    return [x0, y0];
  }
  // arrange lays the whole board out as a network diagram, the way the map
  // does: who opens something in a row at the top, what is opened in a row at
  // the bottom, the server at the left between them, and each network beyond
  // the device that leads to it. It returns a place for everything.
  function arrange(m) {
    const top = [...m.zones, ...m.free], size = new Map(top.map((t) => [t.key, sizeOf(t)])), home = new Map(), named = new Map(m.things.map((t) => [t.name, t]));
    for (const z of m.zones) { home.set(z.key, z.key); for (const t of z.members) home.set(t.key, z.key); }
    for (const t of m.free) home.set(t.key, t.key);
    const out = new Map(), into = new Map(), links = [];
    for (const e of m.doors) {
      const a = home.get(e.a), b = home.get(e.b);
      if (!a || !b || a === b) continue;
      links.push([a, b]);
      // A promise says nothing about who opens what, so it does not choose the row.
      if (e.rec.check) continue;
      out.set(a, (out.get(a) ?? 0) + 1);
      into.set(b, (into.get(b) ?? 0) + 1);
    }
    const behind = (t) => t.kind === "network" || t.kind === "exit", homeOf = (name) => home.get(named.get(name)?.key);
    const score = (t) => (out.get(t.key) ?? 0) - (into.get(t.key) ?? 0), MID = 230, X0 = 60 + 168 + 70;
    // Neighbours with a door between them stand further apart, for what the door says.
    const gap = (a, b) => (links.some(([x, y]) => (x === a.key && y === b.key) || (x === b.key && y === a.key)) ? 170 : 56);
    let up = [], down = [];
    const width = (row) => row.reduce((n, t, i) => n + size.get(t.key).w + (i ? gap(row[i - 1], t) : 0), 0), tall = (row) => Math.max(0, ...row.map((t) => size.get(t.key).h));
    // What has most doors chooses first; what has none goes to the shorter row.
    for (const t of top.filter((t) => t.kind !== "server" && !behind(t) && !t.guestOf).sort((a, b) => Math.abs(score(b)) - Math.abs(score(a)) || size.get(b.key).w - size.get(a.key).w)) (score(t) > 0 ? up : score(t) < 0 ? down : width(up) <= width(down) ? up : down).push(t);
    // In each row, a thing stands near what its doors lead to.
    const near = (row, other) => {
      const at = new Map(other.map((t, i) => [t.key, i])), own = new Map(row.map((t, i) => [t.key, i * (other.length / Math.max(1, row.length))]));
      const mean = (t) => { const xs = links.flatMap(([a, b]) => (a === t.key && at.has(b) ? [at.get(b)] : b === t.key && at.has(a) ? [at.get(a)] : [])); return xs.length ? xs.reduce((x, y) => x + y, 0) / xs.length : own.get(t.key); };
      return row.map((t) => [mean(t), t]).sort((a, b) => a[0] - b[0]).map((x) => x[1]);
    };
    down = near(down, up);
    up = near(up, down);
    // A guest stands next to the device it is a guest of.
    for (const t of top.filter((t) => t.guestOf)) {
      const host = homeOf(t.guestOf), row = down.some((x) => x.key === host) ? down : up.some((x) => x.key === host) ? up : width(up) <= width(down) ? up : down;
      row.splice(row.findIndex((x) => x.key === host) + 1 || row.length, 0, t);
    }
    const nets = top.filter(behind), over = nets.filter((t) => up.some((x) => x.key === homeOf(t.via))), under = nets.filter((t) => !over.includes(t));
    const wide = Math.max(width(up), width(down)), yUp = 60 + (over.length ? CH + 64 : 0), yDown = yUp + (up.length ? tall(up) + (down.length ? MID : 0) : 0);
    const places = {};
    const row = (list, y, foot) => { let x = X0 + (wide - width(list)) / 2; list.forEach((t, i) => { if (i) x += gap(list[i - 1], t); places[t.key] = [Math.round(x), Math.round(foot ? y + tall(list) - size.get(t.key).h : y)]; x += size.get(t.key).w; }); };
    row(up, yUp, true);
    row(down, yDown, false);
    // Networks stand in a row of their own, each under or over its device.
    const beyond = (list, y) => {
      // Side by side in the order of their devices, so that their lines do not cross.
      const col = (t) => { const z = m.byKey?.get(homeOf(t.via)) ?? top.find((x) => x.key === homeOf(t.via)), i = z?.members?.findIndex((x) => x.name === t.via) ?? 0; return i < 0 ? 0 : i % (size.get(z?.key)?.cols ?? 1); };
      const want = list.map((t) => { const at = places[homeOf(t.via)], w = at ? size.get(homeOf(t.via)).w : 0; return [at ? at[0] + w / 2 : X0 + wide, t, col(t)]; }).sort((a, b) => a[0] - b[0] || a[2] - b[2]);
      const span = want.length * CW + (want.length - 1) * 16, groups = new Map();
      for (const [x] of want) groups.set(x, (groups.get(x) ?? 0) + 1);
      let last = -Infinity, seen = new Map();
      for (const [x, t] of want) {
        const n = groups.get(x), i = seen.get(x) ?? 0, at = Math.max(last + CW + 16, x - (n * CW + (n - 1) * 16) / 2 + i * (CW + 16));
        seen.set(x, i + 1);
        places[t.key] = [Math.round(at), y];
        last = at;
      }
      return span;
    };
    beyond(over, 60);
    beyond(under, yDown + tall(down) + 70);
    const both = up.length && down.length, mid = both ? yUp + tall(up) + MID / 2 : yUp + Math.max(tall(up), tall(down)) / 2;
    if (top.some((t) => t.kind === "server")) places.srv = [60, Math.round(mid - 51)];
    return places;
  }
  // layout gives every thing a box. Groups and things in no group sit where
  // they were put; what is inside a group is laid out by the group.
  function layout(m) {
    const out = new Map(), top = [...m.zones, ...m.free];
    // A board on which nothing was ever put anywhere is arranged as a whole.
    if (top.length && !top.some((t) => t.kind !== "server" && plan.places[t.key])) Object.assign(plan.places, arrange(m));
    const taken = () => [...out.values()].filter((b) => !b.zone);
    const place = (t, xy) => {
      const size = sizeOf(t), b = { x: xy[0], y: xy[1], w: size.w, h: size.h, t };
      out.set(t.key, b);
      const inset = (size.w - size.cols * CW - (size.cols - 1) * GAP) / 2;
      if (t.kind === "group") t.members.forEach((c, i) => out.set(c.key, { x: b.x + inset + (i % size.cols) * (CW + GAP), y: b.y + HEAD + Math.floor(i / size.cols) * (CH + GAP), w: CW, h: CH, t: c, zone: t.key }));
    };
    for (const t of top) if (plan.places[t.key]) place(t, plan.places[t.key]);
    for (const t of top) {
      if (plan.places[t.key]) continue;
      const size = sizeOf(t), near = t.via ? out.get(m.things.find((x) => x.name === t.via)?.key) : t.guestOf ? out.get(m.things.find((x) => x.name === t.guestOf)?.key) : null;
      plan.places[t.key] = freeSpot(size.w, size.h, taken(), near && (out.get(near.zone) ?? near), t.kind === "group");
      place(t, plan.places[t.key]);
    }
    return out;
  }
  // relax moves boxes that lie on each other apart, the lower one down.
  function relax(keep) {
    for (let round = 0; round < 12; round++) {
      const top = [...layout(model()).values()].filter((b) => !b.zone).sort((a, b) => a.y - b.y || a.x - b.x);
      let moved = false;
      for (let i = 0; i < top.length; i++) for (let j = i + 1; j < top.length; j++) {
        const a = top[i], b = top[j];
        if (a.x < b.x + b.w + 16 && a.x + a.w + 16 > b.x && a.y < b.y + b.h + 16 && a.y + a.h + 16 > b.y) {
          const [stay, go] = b.t.key === keep ? [b, a] : [a, b];
          plan.places[go.t.key] = [go.x, stay.y + stay.h + ROOM];
          go.y = stay.y + stay.h + ROOM;
          moved = true;
        }
      }
      if (!moved) return;
    }
  }

  // --- Drawing ----------------------------------------------------------------

  const tip = (name) => svg("marker", { id: "tip-" + name, class: name, viewBox: "0 0 10 10", refX: 8.5, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, svg("path", { d: "M1 1.5 9 5 1 8.5z" }));
  const world = svg("g", { class: "world" });
  const dots = svg("pattern", { id: "cv-dots", width: 24, height: 24, patternUnits: "userSpaceOnUse" }, svg("circle", { cx: 1.5, cy: 1.5, r: 1 }));
  const board = svg("svg", { class: "cv-board", tabindex: 0, role: "group", "aria-label": "The network as a drawing. Arrow keys move the view or what is selected." },
    svg("defs", {}, dots, ["live", "fresh", "held", "never", "always", "on"].map(tip)), svg("rect", { class: "ground", width: "100%", height: "100%", fill: "url(#cv-dots)" }), world);
  const side = h("aside", { className: "cv-side", "aria-label": "About what is selected, and what to do next" });
  const bar = h("div", { className: "cv-bar", role: "toolbar", "aria-label": "Canvas tools" });
  const blank = h("div", { className: "cv-blank" });
  const hint = h("p", { className: "cv-hint", role: "status" });
  const root = h("div", { className: "canvas" }, bar, h("div", { className: "cv-body" }, h("div", { className: "cv-stage" }, board, blank, hint), side));

  function look() {
    world.setAttribute("transform", `translate(${N(at.x)} ${N(at.y)}) scale(${at.z.toFixed(3)})`);
    dots.setAttribute("patternTransform", `translate(${N(at.x)} ${N(at.y)}) scale(${at.z.toFixed(3)})`);
  }
  function fit() {
    const r = board.getBoundingClientRect(), top = [...boxes.values()].filter((b) => !b.zone);
    if (!r.width || !top.length) return;
    let x0 = Math.min(...top.map((b) => b.x)), y0 = Math.min(...top.map((b) => b.y)), x1 = Math.max(...top.map((b) => b.x + b.w)), y1 = Math.max(...top.map((b) => b.y + b.h));
    // The doors and what they say reach beyond the boxes.
    const drawn = world.childElementCount ? world.getBBox() : null;
    if (drawn?.width) [x0, y0, x1, y1] = [Math.min(x0, drawn.x), Math.min(y0, drawn.y), Math.max(x1, drawn.x + drawn.width), Math.max(y1, drawn.y + drawn.height)];
    const z = Math.min(1.1, Math.max(0.3, Math.min((r.width - 90) / (x1 - x0), (r.height - 110) / (y1 - y0))));
    at = { z, x: (r.width - (x1 - x0) * z) / 2 - x0 * z, y: (r.height - (y1 - y0) * z) / 2 - y0 * z };
    placed = true;
    look();
  }
  // reveal moves the view so that a thing that was just added can be seen.
  function reveal(key) {
    const r = board.getBoundingClientRect(), b = boxes.get(key);
    if (!b || !r.width) return;
    const x = b.x * at.z + at.x, y = b.y * at.z + at.y;
    if (x < 10 || y < 10 || x + b.w * at.z > r.width - 10 || y + b.h * at.z > r.height - 10) { fit(); tools(); }
  }
  function zoom(by, cx, cy) {
    const r = board.getBoundingClientRect(), px = cx ?? r.width / 2, py = cy ?? r.height / 2, z = Math.min(2, Math.max(0.3, at.z * by));
    at = { z, x: px - ((px - at.x) / at.z) * z, y: py - ((py - at.y) / at.z) * z };
    look();
    tools();
  }

  const glyph = (name, x, y, size = 18) => svg("g", { class: "glyph", transform: `translate(${N(x)} ${N(y)}) scale(${(size / 24).toFixed(3)})` }, shapes(name));
  const port = (x, y) => svg("g", { class: "port", transform: `translate(${N(x)} ${N(y)})` }, svg("circle", { r: 9 }), svg("path", { d: "M-4 0H4M0-4V4" }), svg("title", {}, "Drag from here to what it may open"));
  const stateOf = (t) => (t.real ? (t.kind === "device" ? k.status(t.real) : { look: "net", text: t.kind === "exit" ? "The internet" : t.prefix }) : { look: "plan", text: t.plan?.invite ? "Invited, not here yet" : "Planned" });

  // A plate has soft corners and a lamp is round.
  const square = (cls, x, y, side) => svg("rect", { class: cls, x: N(x), y: N(y), width: side, height: side, rx: cls === "lamp" ? side / 2 : Math.round(side / 4) });
  // The server stands apart in a cloud, as it does on the map: every device
  // talks to it, and it opens nothing.
  function drawCloud(b) {
    const s = st(), n = s.servers?.length ?? 0, sel = picked === b.t.key, cx = b.x + 84, cy = b.y + 50, down = (s.servers ?? []).filter((x) => !x.working).length;
    const text = building() || !n ? "not set up yet" : down ? `${down} not answering` : "holds no key";
    return svg("g", { class: ["thing", "server", building() || !n ? "planned" : "real", down && "bad", sel && "sel"].filter(Boolean).join(" "), "data-key": b.t.key, tabindex: 0, role: "button", "aria-pressed": String(sel), "aria-label": `${n > 1 ? n + " servers" : "The server"}, ${text}. It passes signed changes on and opens nothing.` },
      svg("path", { class: "puff", transform: `translate(${N(b.x)} ${N(b.y - 12)})`, d: CLOUD }),
      square("plate", cx - 15, cy - 24, 30), glyph("servers", cx - 8.4, cy - 17.4, 16.8), !building() && n > 0 && square("lamp", cx + 9, cy - 27, 7),
      svg("text", { class: "name", x: N(cx), y: N(cy + 22), "text-anchor": "middle" }, n > 1 ? `${n} servers` : "the server"), svg("text", { class: "sub", x: N(cx), y: N(cy + 35), "text-anchor": "middle" }, text));
  }
  function drawThing(b, m) {
    const t = b.t;
    if (t.kind === "server") return drawCloud(b);
    const s = stateOf(t), sel = picked === t.key, guest = t.look === "guest";
    const can = reach(t, m);
    const cls = ["thing", t.kind, s.look, t.real || t.kind === "all" ? "real" : "planned", b.zone && "in", sel && "sel", can, tool?.from === t.key && "from", drag?.over === t.key && "over"].filter(Boolean).join(" ");
    const about = t.kind === "all" ? "Every device, also those added later" : t.kind === "device" ? (guest ? "Guest of " + (t.guestOf || "a removed device") : s.text) : t.kind === "exit" ? `The internet, through ${t.via}` : `${t.prefix} through ${t.via}`;
    const label = t.kind === "all" ? "Every device" : `${t.name}, ${t.kind === "device" ? "device" : t.kind === "exit" ? "exit to the internet" : "network behind a device"}, ${s.text.toLowerCase()}`;
    const ic = t.kind === "all" ? "all" : t.kind === "exit" ? "globe" : t.kind === "network" ? "networks" : guest ? "guest" : lookIcon(t.look);
    // Under the name: what a network is, or what is not as usual about a device.
    const sub = clip(t.kind === "all" ? "also later ones" : t.kind === "exit" ? "the internet" : t.kind === "network" ? t.prefix : guest ? "guest" : !t.real ? (t.plan?.invite ? "invited" : "planned") : s.look === "on" ? "" : s.text.toLowerCase(), 17);
    const name = clip(t.kind === "all" ? "Every device" : t.name, 14), cx = b.x + b.w / 2, px = cx - PL / 2, py = b.y + 4, wide = Math.max(name.length * 7, sub.length * 5.800) + 8;
    return svg("g", { class: cls, "data-key": t.key, tabindex: 0, role: "button", "aria-label": label, "aria-pressed": String(sel) },
      svg("rect", { class: "pad", x: N(b.x), y: N(b.y), width: b.w, height: b.h }),
      // The name hides the lines that pass behind it.
      svg("rect", { class: "back", x: N(cx - wide / 2), y: N(py + PL + 5), width: N(wide), height: sub ? 30 : 17 }),
      square("plate", px, py, PL), glyph(ic, cx - 10, py + 8, 20),
      t.kind === "device" && t.real && square("lamp", px + PL - 4, py - 3, 7),
      svg("text", { class: "name", x: N(cx), y: N(py + PL + 17), "text-anchor": "middle" }, name), sub && svg("text", { class: "sub", x: N(cx), y: N(py + PL + 30), "text-anchor": "middle" }, sub),
      !guest && port(px + PL + 1, py + PL / 2), svg("title", {}, `${t.kind === "all" ? "Every device" : t.name}: ${about}`));
  }
  // A group is a dashed frame around its devices, with its name above it.
  function drawZone(b) {
    const z = b.t, sel = picked === z.key, n = z.members.length + z.also.length, top = b.y + LIFT;
    const cls = ["zone", hue(z.name), sel && "sel", tool?.from === z.key && "from", drag?.over === z.key && "over"].filter(Boolean).join(" ");
    return svg("g", { class: cls, "data-key": z.key, tabindex: 0, role: "button", "aria-pressed": String(sel), "aria-label": `Group ${z.name}, ${plural(n, "device")}` },
      svg("rect", { class: "pad", x: N(b.x), y: N(b.y), width: b.w, height: LIFT }),
      svg("rect", { class: "area", x: N(b.x), y: N(top), width: b.w, height: b.h - LIFT, rx: 12 }),
      glyph("groups", b.x + 1, b.y + 2, 13), svg("text", { class: "tag", x: N(b.x + 19), y: N(b.y + 13) }, "@" + clip(z.name, 16)), svg("text", { class: "count", x: N(b.x + b.w - 2), y: N(b.y + 13), "text-anchor": "end" }, n ? String(n) : ""),
      !z.members.length && svg("text", { class: "empty", x: N(b.x + b.w / 2), y: N(b.y + HEAD + CH / 2 - (z.also.length ? 6 : 0)), "text-anchor": "middle" }, "Drop a device here"),
      z.also.length > 0 && svg("text", { class: "also", x: N(b.x + PAD), y: N(b.y + b.h - 9) }, clip("also: " + z.also.map((t) => t.name).join(", "), Math.floor((b.w - 2 * PAD) / 5.800))),
      port(b.x + b.w, top + 16));
  }
  // A line from a device to the network it leads to, or to the device it is a guest of.
  function drawTie(a, b, text, guest) {
    const p = rimOf(a, heart(b)), q = rimOf(b, heart(a));
    return svg("g", { class: guest ? "tie guest" : "tie" }, svg("path", { d: `M${N(p.x)} ${N(p.y)}L${N(q.x)} ${N(q.y)}` }), text && svg("text", { x: N((p.x + q.x) / 2), y: N((p.y + q.y) / 2 - 5), "text-anchor": "middle" }, text));
  }
  // The state of a promise, once the rules were tried.
  const kept = (e) => (e.rec.check && trial && tried && !trial.problems.length ? trial.checks[e.number] : null);
  // shape says where the line of a door runs and where its label sits.
  function shape(e, nth, back) {
    let a = boxes.get(e.a), b = boxes.get(e.b);
    if (!a || !b) return null;
    const r = e.rec;
    const what = r.check ? (r.not ? "never" : "always") + (r.what ? ": " + shortWhat(r.what) : "") : shortWhat(r.what) + (r.until ? " until " + r.until : "");
    const text = e.a === e.b ? "each other: " + what : what;
    let d, mid;
    if (e.a === e.b) {
      // Things in a group opening each other: a loop on the corner of its frame.
      const x = a.x + a.w, y = a.y + LIFT;
      d = `M${N(x - 34)} ${N(y)}C${N(x - 34)} ${N(y - 46)} ${N(x + 46)} ${N(y - 12)} ${N(x)} ${N(y + 30)}`;
      mid = { x: x + 8, y: y - 22 };
    } else {
      // A thing and the group it is in meet at the top of the frame.
      if (b.zone === e.a) a = { ...a, h: HEAD };
      if (a.zone === e.b) b = { ...b, h: HEAD };
      const ca = heart(a), cb = heart(b), len = Math.hypot(cb.x - ca.x, cb.y - ca.y) || 1, ux = (cb.x - ca.x) / len, uy = (cb.y - ca.y) / len;
      // The line is straight, unless a box lies between its ends: then it bows to pass it.
      let bend = 0;
      for (const o of boxes.values()) {
        const inside = a.zone && a.zone === b.zone && o.zone === a.zone;
        if ((o.zone && !inside) || [e.a, e.b, a.zone, b.zone].includes(o.t.key)) continue;
        const f = o.t.kind === "group" ? frameOf(o) : o, c = middle(f), along = (c.x - ca.x) * ux + (c.y - ca.y) * uy, off = (c.y - ca.y) * ux - (c.x - ca.x) * uy, half = (Math.abs(uy) * f.w + Math.abs(ux) * f.h) / 2;
        if (along > 0 && along < len && Math.abs(off) < half + 12) bend = Math.min(460, Math.max(bend, 2 * (off + half + 26) + nth * 26));
      }
      if (bend) {
        const c = { x: (ca.x + cb.x) / 2 - uy * bend, y: (ca.y + cb.y) / 2 + ux * bend };
        const p = rimOf(a, c), q = rimOf(b, c);
        d = `M${N(p.x)} ${N(p.y)}Q${N(c.x)} ${N(c.y)} ${N(q.x)} ${N(q.y)}`;
        mid = { x: p.x / 4 + c.x / 2 + q.x / 4, y: p.y / 4 + c.y / 2 + q.y / 4 };
      } else {
        // Several doors between the same two run side by side, and a door back runs on the other side.
        const side = (back ? 6 : 0) + nth * 11, p = rimOf(a, cb), q = rimOf(b, ca), sx = -uy * side, sy = ux * side;
        d = `M${N(p.x + sx)} ${N(p.y + sy)}L${N(q.x + sx)} ${N(q.y + sy)}`;
        mid = { x: (p.x + q.x) / 2 + sx, y: (p.y + q.y) / 2 + sy };
      }
    }
    const shown = clip(text, 34);
    return { d, mid, shown, w: shown.length * 6.700 + 14 };
  }
  function drawDoor(e, m, { d, mid, shown, w }) {
    const r = e.rec, sel = picked === e.key, k2 = kept(e);
    const kind = r.check ? (r.not ? "never" : "always") : r.src === "held" ? "held" : r.fresh ? "fresh" : "live";
    // A door for a group is also a door of each device in it.
    const sel2 = m.byKey.get(picked), mine = sel2?.kind === "device" ? [picked, "all", ...sel2.groups.map((g) => "g:" + g)] : [picked];
    const near = picked && (mine.includes(e.a) || mine.includes(e.b));
    const cls = ["door", kind, sel && "sel", near && "near", k2 && !k2.ok && "broken"].filter(Boolean).join(" ");
    const say2 = r.check ? `Promise: ${whoText(e.f)} must ${r.not ? "never" : "always be able to"} open ${r.what ? whatText(r.what).toLowerCase() : "anything"} on ${whoText(e.t)}` : `Door: ${whoText(e.f)} can open ${whatText(r.what).toLowerCase()} on ${whoText(e.t)}`;
    return svg("g", { class: cls, "data-key": e.key, tabindex: 0, role: "button", "aria-pressed": String(sel), "aria-label": `${say2}. ${doorState(e)}` },
      svg("path", { class: "hit", d }), svg("path", { class: "line", d, "marker-end": `url(#tip-${sel || near ? "on" : kind})` }),
      svg("g", { class: "label", transform: `translate(${N(mid.x)} ${N(mid.y)})` }, svg("rect", { x: -w / 2, y: -10, width: w, height: 20, rx: 10 }), svg("text", { y: 4, "text-anchor": "middle" }, shown)),
      svg("title", {}, `${say2}. ${doorState(e)}`));
  }
  function doorState(e) {
    const r = e.rec, kp = kept(e);
    if (r.check) return kp ? (kp.ok ? "It holds." : `It is broken: ${kp.why}.`) : r.src === "held" ? "It waits for what is planned." : "";
    if (r.src === "held") return building() ? "Planned: nothing exists yet." : "Planned: it waits for something that has not joined.";
    return r.fresh ? "Not signed yet." : "In effect.";
  }
  // reach says how a thing relates to the selected device: what it can open,
  // and what can open it, by the rules as they would be.
  function reach(t, m) {
    const sel = m.byKey.get(picked);
    if (!sel || sel.kind !== "device" || sel === t || !trial?.access) return "";
    const out = trial.access.some((a) => a.from === sel.name && a.to === t.name), into = trial.access.some((a) => a.to === sel.name && a.from === t.name);
    return out && into ? "both" : out ? "opens" : into ? "opened" : "";
  }

  function draw() {
    if (!plan || drag?.kind === "pan") return;
    M = model();
    boxes = layout(M);
    if (drag?.moved && boxes.has(drag.key)) {
      // What is being dragged follows the pointer, and takes what is in it along.
      const b = boxes.get(drag.key), dx = drag.x - b.x, dy = drag.y - b.y;
      for (const c of boxes.values()) if (c === b || c.zone === drag.key) { c.x += dx; c.y += dy; }
    }
    const zones = [], cards = [], ties = [], doors = [];
    for (const b of boxes.values()) (b.t.kind === "group" ? zones : cards).push(b.t.kind === "group" ? drawZone(b) : drawThing(b, M));
    for (const t of M.things) {
      const other = M.things.find((x) => x.name === (t.via ?? t.guestOf));
      if (other && boxes.has(t.key) && boxes.has(other.key)) ties.push(drawTie(boxes.get(other.key), boxes.get(t.key), t.guestOf ? clip((t.real.guest ?? "").replace(/ on \S+$/, ""), 22) : "", !!t.guestOf));
    }
    // The way to the server: from every frame and every device outside one.
    const srv = boxes.get("srv"), ways = [];
    if (srv) for (const b of boxes.values()) {
      const mine = b.zone ? [] : b.t.kind === "group" ? b.t.members.filter((t) => t.kind === "device") : b.t.kind === "device" ? [b.t] : [];
      if (!mine.length) continue;
      // It runs level from the cloud and then straight up or down, so that the ways share one line.
      const c = middle(srv), f = b.t.kind === "group" ? frameOf(b) : b, x = heart(b).x, level = c.y > f.y && c.y < f.y + f.h, q = rimOf(b, c);
      ways.push(svg("path", { class: mine.some((t) => t.real) ? "uplink" : "uplink planned", d: level ? `M${N(c.x)} ${N(c.y)}L${N(q.x)} ${N(q.y)}` : `M${N(c.x)} ${N(c.y)}H${N(x)}V${N(f.y > c.y ? (b.t.kind === "group" ? f.y : f.y + 1) : f.y + f.h)}` }));
    }
    const seen = {}, labels = [], pairs = new Set(M.doors.map((e) => e.a + ">" + e.b));
    for (const e of M.doors) {
      const pair = [e.a, e.b].join(">"), nth = (seen[pair] = (seen[pair] ?? -1) + 1), g = shape(e, nth, pairs.has(e.b + ">" + e.a));
      if (!g) continue;
      // A label that would lie on another, or on a thing outside the groups, steps aside.
      const lone = [...boxes.values()].filter((o) => !o.zone && o.t.kind !== "group").map((o) => ({ x: o.x + o.w / 2, y: o.y + o.h / 2, w: o.w, h: o.h }));
      const hits = (l) => Math.abs(l.x - g.mid.x) < (l.w + g.w) / 2 + 4 && Math.abs(l.y - g.mid.y) < ((l.h ?? 20) + 20) / 2 + 2;
      for (let n = 0; n < 8 && (labels.some(hits) || lone.some(hits)); n++) g.mid.y += 23;
      labels.push({ ...g.mid, w: g.w });
      doors.push(drawDoor(e, M, g));
    }
    let wire = null;
    if (drag?.kind === "door" && drag.to) {
      const from = boxes.get(drag.from), to = boxes.get(drag.over), end = to ? rimOf(to, heart(from)) : drag.to, p = rimOf(from, end);
      wire = svg("path", { class: "wire", d: `M${N(p.x)} ${N(p.y)}L${N(end.x)} ${N(end.y)}`, "marker-end": "url(#tip-on)" });
    }
    // What is dragged lies on top, with what is in it.
    const dragged = drag?.moved ? zones.concat(cards).filter((g) => g.dataset.key === drag.key || boxes.get(g.dataset.key)?.zone === drag.key) : [];
    const focus = board.contains(document.activeElement) ? document.activeElement.dataset?.key : null;
    // Drawing replaces every shape, so the keyboard would lose its place.
    const held = board.contains(document.activeElement) ? document.activeElement.dataset?.key : null;
    world.replaceChildren(...ways, ...zones, ...ties, ...doors, ...cards, ...dragged, ...(wire ? [wire] : []));
    if (held) ([...world.children].find((c) => c.dataset.key === held) ?? board).focus({ preventScroll: true });
    board.classList.toggle("lit", !!picked);
    board.classList.toggle("drawing", !!tool || drag?.kind === "door");
    if (focus) world.querySelector(`[data-key="${CSS.escape(focus)}"]`)?.focus({ preventScroll: true });
    if (!placed) { look(); requestAnimationFrame(fit); }
    blank.hidden = boxes.size > 0;
    hint.textContent = tool ? (tool.from ? "Now click what it may open. Esc cancels." : "Click who the door is for. Esc cancels.") : drag?.kind === "door" ? "Let go on what it may open." : "";
    hint.hidden = !hint.textContent;
  }
  let waiting = false;
  function soon() {
    if (waiting) return;
    waiting = true;
    requestAnimationFrame(() => { waiting = false; draw(); });
  }

  // --- The pointer and the keys -----------------------------------------------

  function where(e) {
    const r = board.getBoundingClientRect();
    return { x: (e.clientX - r.left - at.x) / at.z, y: (e.clientY - r.top - at.y) / at.z };
  }
  // under names the innermost thing at p, other than not.
  function under(p, not, zonesOnly) {
    let found = null;
    for (const [key, b] of boxes) if (key !== not && b.t.kind !== "server" && inside(b, p) && !(zonesOnly && b.t.kind !== "group") && (!found || b.zone)) found = key;
    return found;
  }
  function pick(key) {
    if (tool && key === "srv") return say("No door leads to the server or from it: it opens nothing, and every device reaches it anyway.");
    if (tool && key && !key.startsWith("e:")) {
      if (!tool.from) { tool = { from: key }; return draw(); }
      const from = tool.from;
      tool = null;
      draw();
      return doorDialog(from, key);
    }
    picked = key;
    draw();
    inspect();
  }
  board.addEventListener("pointerdown", (e) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    const p = where(e), el = e.target.closest?.("[data-key]"), key = el?.dataset.key, b = boxes.get(key);
    board.setPointerCapture(e.pointerId);
    if (!board.contains(document.activeElement) || document.activeElement !== el) board.focus({ preventScroll: true });
    if (key && e.target.closest(".port")) drag = { kind: "door", from: key, start: p };
    else if (!key) drag = { kind: "pan", sx: e.clientX, sy: e.clientY, x: at.x, y: at.y };
    else if (!b) drag = { kind: "tap", key };
    else drag = { kind: "move", key, start: p, dx: p.x - b.x, dy: p.y - b.y, x: b.x, y: b.y };
  });
  board.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const p = where(e);
    if (drag.kind === "pan") {
      if (Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) > 3) drag.moved = true;
      at = { ...at, x: drag.x + e.clientX - drag.sx, y: drag.y + e.clientY - drag.sy };
      return look();
    }
    if (drag.kind === "door") { drag.to = p; drag.over = under(p, drag.from); return soon(); }
    if (drag.kind !== "move" || tool) return;
    if (!drag.moved && Math.hypot(p.x - drag.start.x, p.y - drag.start.y) * at.z < 5) return;
    const t = boxes.get(drag.key)?.t;
    drag.moved = true;
    drag.x = p.x - drag.dx;
    drag.y = p.y - drag.dy;
    drag.over = t?.kind === "device" && t.look !== "guest" ? under(p, drag.key, true) : null;
    soon();
  });
  const finish = (e) => {
    const d = drag;
    drag = null;
    if (!d) return;
    if (e.type === "pointercancel") return draw();
    const p = where(e);
    if (d.kind === "pan") { if (!d.moved) { tool = null; pick(null); } return draw(); }
    if (d.kind === "tap") return pick(d.key);
    if (d.kind === "door") {
      // Let go on the group it started from: the things in it open each other.
      let to = d.over ?? (Math.hypot(p.x - d.start.x, p.y - d.start.y) > 40 ? under(p) : null);
      if (to === d.from && !to.startsWith("g:")) to = null;
      draw();
      if (to) doorDialog(d.from, to);
      else if (d.to) say("Let go on a device, a group or a network to open a door to it.");
      return;
    }
    if (!d.moved) return pick(d.key);
    dropped(d);
  };
  board.addEventListener("pointerup", finish);
  board.addEventListener("pointercancel", finish);
  board.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = board.getBoundingClientRect();
    if (e.ctrlKey || e.metaKey) return zoom(Math.exp(-e.deltaY * 0.01), e.clientX - r.left, e.clientY - r.top);
    at = { ...at, x: at.x - e.deltaX, y: at.y - e.deltaY };
    look();
  }, { passive: false });
  board.addEventListener("dblclick", (e) => {
    const t = M?.byKey.get(e.target.closest?.("[data-key]")?.dataset.key);
    if (t?.kind === "device" && t.real) k.deviceDrawer(t.name);
  });
  board.addEventListener("keydown", (e) => {
    // After a click the board itself has the keyboard, and the keys are for what was clicked.
    const key = e.target.dataset?.key ?? (e.target === board ? picked : null), step = e.shiftKey ? 48 : 12, move = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] }[e.key];
    if (e.key === "Escape") { tool = null; return pick(null); }
    if ((e.key === "Enter" || e.key === " ") && key) { e.preventDefault(); return pick(key); }
    if ((e.key === "Delete" || e.key === "Backspace") && key && key === picked) { e.preventDefault(); return remove(key); }
    if (e.key === "+" || e.key === "=") return zoom(1.2);
    if (e.key === "-") return zoom(1 / 1.2);
    if (!move) return;
    e.preventDefault();
    const b = boxes.get(key);
    if (!b || b.zone) { at = { ...at, x: at.x - move[0] * step * 2, y: at.y - move[1] * step * 2 }; return look(); }
    plan.places[key] = [b.x + move[0] * step, b.y + move[1] * step];
    save();
    draw();
  });
  addEventListener("keydown", (e) => {
    if (!root.isConnected || dialog.open || !(e.metaKey || e.ctrlKey) || e.key.toLowerCase() !== "z" || document.activeElement?.matches("input, textarea, select")) return;
    e.preventDefault();
    if (e.shiftKey) back(redone, undone); else back(undone, redone);
  });

  // dropped is called when something was dragged and let go.
  function dropped(d) {
    const b = boxes.get(d.key), t = b?.t;
    if (!t) return draw();
    const zone = b.zone ? M.byKey.get(b.zone) : null, over = d.over ? M.byKey.get(d.over) : null;
    if (t.kind !== "device" || t.look === "guest" || (!zone && !over)) {
      // A group, a network or a device in no group stays where it was put.
      mark();
      plan.places[d.key] = [Math.round(d.x), Math.round(d.y)];
      relax(d.key);
      save();
      return draw();
    }
    if (over === zone) return draw(); // back where it came from
    const groups = [...new Set([...(over ? [over.name] : []), ...t.groups.filter((g) => g !== zone?.name && g !== over?.name)])];
    regroup(t, groups, [Math.round(d.x), Math.round(d.y)]);
  }
  // regroup puts a device in other groups. For a planned one that is a stroke
  // of the pen. For a real one it is a signed change, shown first.
  async function regroup(t, groups, xy) {
    if (t.plan) {
      if (t.plan.invite) { draw(); return say(`A link for ${t.name} was already made, and it says which groups the device joins. Cancel that invite under Invites to move ${t.name}.`, true); }
      mark();
      t.plan.groups = groups;
      if (!groups.length && xy) plan.places[t.key] = xy;
      relax(t.key);
      return changed();
    }
    draw();
    let v;
    try { v = await api("groups-check", { id: t.real.id, groups }); } catch (e) { return say(e.message, true); }
    const to = groups.length ? showGroups(groups) : "no group";
    if (v.broken.length) return ask(`${t.name} cannot go there`, h("p", { className: "banner bad" }, "It would break a promise in the rules:"),
      h("ul", {}, v.broken.map((c) => h("li", {}, c.why, " ", h("code", {}, c.text)))), h("p", {}, "Change the rule or the promise first, then move it."), actions(cancel("Close")));
    sure(`Put ${t.name} in ${to}?`, "Sign this change", "main", (b) => run(b, "groups", { id: t.real.id, groups, confirmed: v.id }, () => {
      if (!groups.length && xy) { plan.places[t.key] = xy; save(); }
      delete plan.wants[t.real.id];
      return `${t.name} is in ${to}.`;
    }), h("p", {}, "A group is part of the network, so this is signed, and every device follows it as soon as it hears."), h("h3", {}, "What it changes"), changes(v.changes));
    dialog.classList.add("wide");
  }

  // --- Adding and removing ----------------------------------------------------

  const used = () => new Set([...st().devices.map((d) => d.name), ...st().routes.map((r) => r.name), ...plan.things.map((t) => t.name)]);
  function unused(base) {
    const names = used();
    for (let n = 1; ; n++) { const name = n === 1 ? base : `${base}-${n}`; if (!names.has(name)) return name; }
  }
  // centre is where a new thing goes: the middle of what is in view.
  function centre(w, h2) {
    const r = board.getBoundingClientRect(), taken = [...boxes.values()].filter((b) => !b.zone);
    const x = Math.round(((r.width || 900) / 2 - at.x) / at.z - w / 2), y = Math.round(((r.height || 600) / 2 - at.y) / at.z - h2 / 2);
    const hits = (px, py) => taken.some((b) => px < b.x + b.w + 16 && px + w + 16 > b.x && py < b.y + b.h + 16 && py + h2 + 16 > b.y);
    for (let i = 0; i < 40; i++) if (!hits(x + i * 28, y + i * 28)) return [x + i * 28, y + i * 28];
    return [x, y];
  }
  function addDevice(group) {
    mark();
    const t = { id: newID(), kind: "device", name: unused("device"), look: "laptop", groups: group ? [group] : [], prefix: "", via: "", invite: "" };
    plan.things.push(t);
    if (!group) plan.places["p:" + t.id] = centre(CW, CH);
    picked = "p:" + t.id;
    relax("p:" + t.id);
    changed();
    reveal(group ? "g:" + group : "p:" + t.id);
    side.querySelector("input[name=name]")?.select();
  }
  function addGroup() {
    mark();
    let name = "group";
    for (let n = 2; M.zones.some((z) => z.name === name); n++) name = "group-" + n;
    plan.groups.push(name);
    plan.places["g:" + name] = centre(LEAST, HEAD + CH + PAD);
    picked = "g:" + name;
    relax("g:" + name);
    changed();
    reveal("g:" + name);
    side.querySelector("input[name=name]")?.select();
  }
  function addBehind(exit) {
    const devices = M.things.filter((t) => t.kind === "device" && t.look !== "guest").map((t) => [t.name, t.real ? t.name : `${t.name} (planned)`]);
    if (!devices.length) return say(exit ? "Add a device first: an exit is a device that carries the others' internet traffic." : "Add a device first: such a thing is reached through a device near it.", true);
    const sel = M.byKey.get(picked), via = sel?.kind === "device" ? sel.name : devices[0][0];
    ask(exit ? "Plan an exit" : "Plan a network behind a device", lede(exit ? "An exit lets other devices send their internet traffic through one device, for example from a café through the one at home." : "For things that cannot run knock, such as a printer, a camera or a whole office network. A device that sits next to them passes traffic on."),
      form("cv-behind", (v) => {
        const t = { id: newID(), kind: exit ? "exit" : "network", name: v.name.trim(), look: "", groups: [], prefix: exit ? "" : v.prefix.trim(), via: v.via, invite: "" };
        if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(t.name)) return alarm("A name is made of lower-case letters, digits and hyphens, such as office-printer.");
        if (used().has(t.name)) return alarm(`Something is already named ${t.name}. Names must differ, because rules use them.`);
        mark();
        plan.things.push(t);
        picked = "p:" + t.id;
        dialog.close();
        changed();
        relax("p:" + t.id);
        changed();
        reveal("p:" + t.id);
      },
      field("Name", "name", { required: true, placeholder: exit ? "home-internet" : "printer", value: exit ? unused("internet") : "" }, "Rules and people use this name. Lower case, no spaces."),
      !exit && field("Its address, or the network's", "prefix", { required: true, placeholder: "192.168.1.20" }, "One address such as 192.168.1.20, or a range such as 192.168.1.0/24."),
      choose(exit ? "Which device is the exit" : "Through which device", "via", devices, via, "It must run Linux and stay switched on."), problem(),
      actions(h("button", { className: "main" }, "Put it on the canvas"), cancel())));
  }
  const alarm = (text) => { const p = dialog.querySelector(".alarm"); if (p) p.textContent = text; };

  // remove takes a planned thing, an empty group or a door off the canvas.
  function remove(key) {
    const t = M.byKey.get(key), e = M.doors.find((x) => x.key === key);
    if (e) {
      mark();
      const i = only(e);
      put(e.rec.src, i, []);
      picked = null;
      return changed();
    }
    if (!t || t.kind === "server") return;
    if (t.kind === "all") { mark(); delete plan.places.all; picked = null; return changed(); }
    if (t.real) return t.kind === "device" ? k.removeDialog(t.real) : say(`${t.name} is real. Remove it on the Networks page.`);
    const mine = M.doors.filter((d) => d.a === key || d.b === key), name = t.kind === "group" ? "@" + t.name : t.name;
    if (t.kind === "group" && [...t.members, ...t.also].some((x) => x.real)) return say(`${name} has devices in it. Move them out first.`, true);
    const go = () => {
      mark();
      // Its doors go with it, each rule cut down to what is left.
      for (const src of ["rules", "held"]) {
        const lines = src === "held" ? plan.held : k.rules.get().split("\n");
        const kept2 = lines.flatMap((line) => {
          const [rule, ...note] = line.split("#"), r = parse(rule)[0];
          if (needWho(line) === name) return [];
          if (!r) return [line];
          const cut = (s) => list(s).filter((x) => x !== name).join(", "), from = cut(r.from), to = cut(r.to);
          return from && to ? [from === r.from && to === r.to ? line : lineOf({ ...r, from, to, note: note.join("#").trim() })] : [];
        });
        if (src === "held") plan.held = kept2; else if (kept2.join("\n") !== lines.join("\n")) k.rules.set(kept2.join("\n"), true);
      }
      if (t.kind === "group") {
        plan.groups = plan.groups.filter((g) => g !== t.name);
        for (const x of plan.things) x.groups = x.groups.filter((g) => g !== t.name);
        delete plan.places[key];
      } else {
        for (const x of plan.things.filter((x) => x.via === t.name)) drop(x);
        drop(t.plan);
      }
      picked = null;
      dialog.close();
      changed();
    };
    if (!mine.length && !(t.kind === "group" && t.members.length)) return go();
    sure(`Take ${name} off the canvas?`, "Take it off", "remove", go, h("p", {}, mine.length ? `${plural(mine.length, "door or promise", "doors and promises")} that ${mine.length === 1 ? "names" : "name"} it ${mine.length === 1 ? "goes" : "go"} with it.` : "Its devices stay, in no group."),
      mine.some((d) => d.rec.src === "rules" && !d.rec.fresh) && h("p", {}, "Some of those are in effect now. They stay in effect until you review and sign."));
  }

  // --- Doors and promises -----------------------------------------------------

  const tokenOf = (t) => (t.kind === "all" ? "*" : t.kind === "group" ? "@" + t.name : t.name);
  function ends() {
    const who = [["*", "Every device"], ...M.zones.map((z) => ["@" + z.name, `Group @${z.name}`]), ...M.things.filter((t) => t.kind === "device" && t.look !== "guest").map((t) => [t.name, t.real ? t.name : `${t.name} (planned)`])];
    return { who, where: [...who, ...M.things.filter((t) => t.kind !== "device").map((t) => [t.name, t.kind === "exit" ? `${t.name} (the internet)` : `${t.name} (network)`])] };
  }
  // doorDialog asks what may pass between two things, as a sentence.
  function doorDialog(a, b) {
    const from = M.byKey.get(a), to = M.byKey.get(b), { who, where } = ends();
    if (from && from.kind !== "device" && from.kind !== "group" && from.kind !== "all") return say("A door starts at a device or a group. A network or an exit can only be where it leads.", true);
    if (from?.look === "guest" || to?.look === "guest") return say("No rule applies to a guest. It has what it was given when it was let in.", true);
    const custom = field("Which service", "custom", { placeholder: "tcp/8080" }, "A protocol and a port, such as tcp/8080 or udp/5000-5010.");
    custom.hidden = true;
    const until = field("Until (optional)", "until", { type: "date" }, "The last day the door works. Empty means it stays open.");
    const about = h("p", { className: "quiet" });
    const explain = (kind) => {
      about.textContent = kind === "allow" ? "A door opens one way only. For the way back, draw a second one." : kind === "never" ? "A promise is not a door. It is a line the rules must not cross: no change that would break it can be signed, whoever makes it." : "A promise is not a door. It says what must stay possible: no change that would shut it can be signed.";
      until.hidden = kind !== "allow";
    };
    ask("What may pass?", form("cv-door", async (v, button) => {
      const what = v.what === "custom" ? v.custom.trim().toLowerCase() : v.what;
      if (!what) return custom.querySelector("input").focus();
      const r = v.kind === "allow" ? { from: v.from, to: v.to, what, until: v.until, note: v.note.trim() } : { check: true, not: v.kind === "never", from: v.from, to: v.to, what: v.kind === "never" && what === "any" ? "" : what, note: v.note.trim() };
      if (records().some((x) => norm(x) === norm(r))) return alarm("That is on the canvas already.");
      // Let the program that will enforce the rule read it first.
      button.disabled = true;
      try {
        const v2 = await api("plan-try", { rules: fullText().replace(/\n*$/, "\n") + lineOf(r), things: plan.things });
        if (v2.problems.length) return alarm(v2.problems.map((p) => p.replace(/^line \d+: /, "")).join(" "));
      } catch (e) { return alarm(e.message); } finally { button.disabled = false; }
      mark();
      addLine(r);
      dialog.close();
      changed();
      const made = M.doors.find((d) => norm(d.rec) === norm(r));
      if (made) pick(made.key);
    },
    h("div", { className: "row sentence" }, choose("Who", "from", who, from ? tokenOf(from) : who[1]?.[0]),
      choose("", "kind", [["allow", "may open"], ["never", "must never open"], ["always", "must always be able to open"]], "allow", null, { "aria-label": "May or must", onchange: (e) => explain(e.target.value) }),
      choose("What", "what", [...SERVICES, ["custom", "Something else"]], "any", null, { onchange: (e) => { custom.hidden = e.target.value !== "custom"; } }), custom,
      h("span", { className: "join" }, "on"), choose("Where", "to", where, to ? tokenOf(to) : where[2]?.[0] ?? "*")),
    until, field("Why (optional)", "note", { maxLength: 120 }, "A few words for whoever reads the rules later."), about, problem(),
    actions(h("button", { className: "main" }, "Draw it"), cancel())));
    dialog.classList.add("wide");
    explain("allow");
  }
  // setDoor changes what one door opens, or until when.
  function setDoor(e, change) {
    mark();
    const i = only(e), r = { ...records().find((x) => x.src === e.rec.src && x.i === i), ...change };
    put(e.rec.src, i, [lineOf(r)]);
    changed();
    const made = M.doors.find((d) => d.rec.src === e.rec.src && d.rec.i === i);
    if (made) { picked = made.key; draw(); inspect(); }
  }

  // review shows what the unsigned doors would change, and signs exactly that.
  async function review(button) {
    const text = k.rules.get();
    let v;
    button.disabled = true;
    try { v = await api("policy-check", { text }); } catch (e) {
      return ask("These rules cannot be signed", h("p", { className: "alarm" }, e.message), h("p", {}, "Open the Rules page to see every line, or undo the last change here."), actions(h("a", { className: "button", href: "#rules", onclick: () => dialog.close() }, "Open the rules"), cancel("Close")));
    } finally { button.disabled = false; }
    const broken = v.checks.filter((c) => !c.ok);
    const sign = h("button", { className: "main", disabled: true, onclick: () => run(sign, "policy-apply", { text, id: v.id }, () => {
      // A line that came in while this was open was not signed, and stays.
      if (k.rules.raw() === text) { k.rules.set(undefined, true); plan.base = null; }
      save();
      return "Signed. Devices follow the new rules as soon as they receive them.";
    }) }, "Sign and apply");
    // The table says what changes between devices that exist. A promise, or a
    // door for a group with nobody in it, changes nothing there, so every
    // line that goes in or out is listed too.
    const was = linesOf(st().policy ?? ""), will = linesOf(text);
    const word = (l, door, promise, need) => (/^check\b/.test(l) ? promise : /^require\b/.test(l) ? need : door);
    const lines = [...will.filter((l) => !was.includes(l)).map((l) => [l, "plus", word(l, "New", "New promise", "New requirement")]), ...was.filter((l) => !will.includes(l)).map((l) => [l, "minus", word(l, "Removed", "Promise removed", "Requirement removed")])];
    if (!broken.length) setTimeout(() => { sign.disabled = false; }, 700);
    // A new network has empty groups, and every rule for one says so. Once is enough.
    const empties = [...new Set(v.notes.map((n) => n.match(/no device is in group (@\S+) yet/)?.[1]).filter(Boolean))];
    const notes = [...new Set(v.notes.filter((n) => !/no device is in group/.test(n)).map((n) => n.replace(/^line \d+: /, "")))];
    ask("Review and sign", lede("Nothing has changed yet. This is exactly what your signature would change, for every pair of devices."),
      empties.length > 0 && h("p", { className: "banner note" }, `No device is in ${empties.join(", ")} yet. A door for an empty group opens nothing until a device joins the group.`),
      notes.map((n) => h("p", { className: "banner warn" }, "Note: " + n[0].toUpperCase() + n.slice(1) + ".")), changes(v.changes),
      v.unfit?.length > 0 && h("p", { className: "banner warn" }, `With these rules, ${v.unfit.map((u) => `${u.name} (it must run ${u.unmet.join("; ")})`).join(", ")} would open nothing.`),
      lines.length > 0 && [h("h3", {}, "Lines of the rules"), h("ul", { className: "cv-lines" }, lines.map(([l, cls, word]) => h("li", { className: cls }, h("b", {}, word), h("code", {}, l))))],
      v.checks.length > 0 && h("ul", { className: "held" }, v.checks.map((c) => h("li", { className: c.ok ? "yes" : "no" }, icon(c.ok ? "ok" : "bad"), h("span", {}, h("code", {}, c.text), h("small", {}, c.ok ? "Still holds." : `Would break: ${c.why}.`))))),
      broken.length > 0 && h("p", { className: "banner bad" }, `This cannot be signed, because it breaks ${broken.length === 1 ? "a promise" : "promises"}. Change the door, or delete the promise if it no longer says what you want.`),
      plan.held.length > 0 && h("p", { className: "quiet" }, `${plural(plan.held.length, "planned line stays", "planned lines stay")} on the canvas and ${plan.held.length === 1 ? "is" : "are"} not part of this.`),
      problem(), actions(sign, cancel()));
    dialog.classList.add("wide");
  }

  // --- Blueprints ---------------------------------------------------------------

  // tidy arranges everything again. It can be undone like any other change.
  function tidyUp() {
    if (!boxes.size) return;
    mark();
    Object.assign(plan.places, arrange(M));
    placed = false;
    save();
    draw();
    tools();
  }
  function useBlueprint(t) {
    mark();
    const before = new Set(M.zones.map((z) => z.name));
    for (const g of t.groups) if (!before.has(g) && !plan.groups.includes(g)) plan.groups.push(g);
    for (const d of t.devices ?? []) if (!used().has(d.name)) plan.things.push({ id: newID(), kind: "device", name: d.name, look: d.look, groups: [d.group], prefix: "", via: "", invite: "" });
    for (const r of parse(t.text)) addLine(r);
    // Its groups go in a row under what is there already.
    const m = model(), floor = Math.max(20, ...[...boxes.values()].filter((b) => !b.zone).map((b) => b.y + b.h + 70));
    const wide = Math.max(620, board.getBoundingClientRect().width - 60);
    let x = 60, y = floor + 40, tall = 0;
    // On an empty board the whole blueprint is arranged at once (see layout).
    for (const g of boxes.size ? t.groups : []) {
      const z = m.zones.find((q) => q.name === g);
      if (!z || plan.places[z.key]) continue;
      const size = sizeOf(z);
      if (x > 60 && x + size.w > wide) { x = 60; y += tall + 120; tall = 0; }
      plan.places[z.key] = [x, y];
      x += size.w + 150;
      tall = Math.max(tall, size.h);
    }
    picked = null;
    placed = false;
    dialog.close();
    changed();
    say(`“${t.name}” is on the canvas as a plan. Rename, add and remove until it is your network.`);
  }
  function blueprints() {
    const cards = st().templates.map((t) => h("button", { type: "button", className: "choice", onclick: () => useBlueprint(t) }, icon("template"), h("strong", {}, t.name), h("span", {}, t.about)));
    ask("Start from a blueprint", lede("A blueprint puts groups, a few example devices and the doors between them on the canvas, with promises that keep them true. It is a plan: nothing is signed, and you can change every part."),
      h("div", { className: "choices" }, cards), boxes.size > 0 && h("p", { className: "quiet" }, "It is added to what is on the canvas. Nothing is replaced."), actions(cancel()));
    dialog.classList.add("wide");
  }

  // --- Making it real -----------------------------------------------------------

  // Creating the network is the same from here as from the start page.
  const createDialog = () => k.create(plan.name || "home");
  // realise helps to add a planned device for real.
  function realise(t) {
    const s = st(), joins = t.groups.length ? `It joins ${showGroups(t.groups)}, as drawn.` : "It joins no group.";
    const choice = (ic, title, text, act) => h("button", { type: "button", className: "choice", onclick: act }, icon(ic), h("strong", {}, title), h("span", {}, text));
    const here = () => {
      const join = [h("div", { className: "command plain" }, h("code", {}, s.join_link), k.copy(s.join_link)), k.terminal(`sudo knock join --name ${t.name} ${s.join_link}`, "sudo knock service install")];
      ask(`Add ${t.name}: it is here`, steps([["Put knock on it", "Copy the knock program to it. It runs on Linux and macOS."],
        [`Open knock on it, choose Connect this computer, and call it ${t.name}`, "A window asks for a link. Give it this one, which is not a secret. The device then shows a code.", join],
        s.sign_in ? ["Let it in", `It appears at the top of this page once its owner has signed in. Under Groups and expiry, give it: ${t.groups.join(", ") || "no group"}.`]
          : ["Type the code here", "It proves that this is the device in front of you. " + joins, form("cv-code", (v, b) => run(b, "approve", { code: v.code, groups: t.groups, expires: "" }, (d) => {
            // The code was typed for this drawing, so the device is this one.
            letIn = { id: t.id, name: d.name };
            const other = plan.things.some((x) => x.id !== t.id && x.name === d.name);
            return `${d.name} is in. Its address is ${d.ip}.${d.note ? " " + d.note : ""}${other ? ` It did not call itself ${t.name}, and ${d.name} is something else on the canvas, so ${t.name} stays planned.` : ""}`;
          }), h("div", { className: "row" }, field("Code on the device", "code", { className: "code", required: true, placeholder: "XXXX-XXXX-XXXX-XXXX", maxLength: 24 }), h("button", { className: "main" }, "Let it in")), problem())]]), actions(h("button", { type: "button", onclick: () => realise(t) }, "Back"), cancel("Close")));
      dialog.classList.add("wide");
    };
    const link = () => ask(`Send a link for ${t.name}`, lede("Whoever opens the link on a device adds that device, without you approving it. So send it privately. It works for one device."),
      form("cv-link", async (v, b) => {
        let made;
        await run(b, "invite", { uses: 1, hours: Number(v.hours), groups: t.groups, devices: "" }, (x) => { made = x; });
        if (!made) return;
        const mine = plan.things.find((x) => x.id === t.id);
        if (mine) { mine.invite = made.id; changed(); }
        next(`The link for ${t.name}`, lede(`It is shown only once and works until ${when(made.until)}. Send it by a private channel.`), h("code", { className: "secret" }, made.link), k.forPhone(made.link),
          steps([["On the device", `They open knock, choose Connect this computer, call it ${t.name}, and paste the link when a window asks for it.`, k.terminal(`sudo knock join --name ${t.name} -`, "sudo knock service install")],
            ["The canvas notices", `${t.name} turns from planned to real here, and the doors that waited for it can be signed.`]]),
          actions(h("button", { className: "main", onclick: async (e) => { await navigator.clipboard.writeText(made.link); e.target.textContent = "Copied"; } }, "Copy link"), cancel("Done")));
      }, h("p", {}, joins), choose("The link works for", "hours", [["1", "One hour"], ["24", "One day"], ["168", "One week"]], "24"), problem(), actions(h("button", { className: "main" }, "Create link"), h("button", { type: "button", onclick: () => realise(t) }, "Back"))));
    ask(`Add ${t.name} for real`, lede("A device is anything that runs knock. Adding one takes about a minute, and it can open nothing until a door allows it."),
      h("div", { className: "choices" }, choice("devices", "I have the device here", "Run one command on it, then let it in on this page.", here), choice("invites", "Send a link instead", "For someone else's device, or one that is far away.", link)), actions(cancel()));
  }

  // --- The side panel -----------------------------------------------------------

  const sect = (title, ...content) => h("section", {}, title && h("h3", {}, title), content);
  const pill = (t) => h("button", { type: "button", className: "chip", onclick: () => pick(t.key) }, t.kind === "group" ? "@" + t.name : t.kind === "all" ? "every device" : t.name);
  const doorsOf = (key) => M.doors.filter((e) => e.a === key || e.b === key);
  const doorText = (e) => (e.rec.check ? [h("strong", {}, whoText(e.f)), e.rec.not ? " must never open " : " must always be able to open ", h("em", {}, e.rec.what ? whatText(e.rec.what).toLowerCase() : "anything"), " on ", h("strong", {}, whoText(e.t))]
    : [h("strong", {}, whoText(e.f)), " can open ", h("em", {}, whatText(e.rec.what).toLowerCase()), " on ", h("strong", {}, whoText(e.t))]);
  const doorList = (key) => {
    const mine = doorsOf(key);
    return mine.length ? h("ul", { className: "cv-doors" }, mine.map((e) => h("li", {}, h("button", { type: "button", className: "link", onclick: () => pick(e.key) }, doorText(e))))) : h("p", { className: "quiet" }, "None. Drag from the ", h("b", {}, "+"), " on its edge to what it may open.");
  };
  // Leaving the field saves the name too, but not a name that was just saved:
  // a field that is being replaced loses the keyboard once more.
  const nameField = (now, label, set) => {
    const tidy = (v) => v.trim().toLowerCase().replace(/^@/, "");
    let last = now;
    const go = (v) => { last = v; set(v); };
    return h("form", { onsubmit: (e) => { e.preventDefault(); go(tidy(new FormData(e.target).get("name"))); } },
      field(label, "name", { value: now, required: true, maxLength: 63, onblur: (e) => { const v = tidy(e.target.value); if (v && v !== last) go(v); } }));
  };
  const validName = (name) => (/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(name) ? "" : "A name is made of lower-case letters, digits and hyphens, such as living-room-tv.");

  function inspectServer() {
    const s = st(), n = s.servers?.length ?? 0;
    return [h("h2", {}, icon("servers"), n > 1 ? `${n} servers` : "The server"),
      h("p", { className: "cv-state " + (building() || !n ? "plan" : "on") }, building() || !n ? "Not set up yet" : n > 1 ? `${n} servers, each a copy of the others` : "In the network"),
      h("p", {}, "Devices find each other through it and get every signed change from it. It holds no key: each device checks a change itself, so a server cannot open anything."),
      h("p", { className: "quiet" }, "The dotted lines show who talks to it. That needs no rule, and no door leads to it or from it."),
      h("div", { className: "actions" }, building() ? h("button", { className: "main", onclick: createDialog }, "Create the network") : h("a", { className: "button", href: "#servers" }, "Manage on the Servers page"))];
  }
  function inspectThing(t) {
    if (t.kind === "server") return inspectServer();
    const s = stateOf(t), opens = trial?.access?.filter((a) => a.from === t.name) ?? [], opened = trial?.access?.filter((a) => a.to === t.name) ?? [];
    const acc = (rows, other) => (rows.length ? h("ul", { className: "cv-reach" }, rows.map((a) => h("li", {}, h("strong", {}, a[other], t.real && M.things.some((x) => x.name === a[other] && !x.real) && h("small", {}, " planned")), h("span", {}, shortWhat(a.allow))))) : h("p", { className: "quiet" }, "Nothing."));
    if (t.kind === "all") return [h("h2", {}, icon("all"), "Every device"), h("p", {}, "Stands for all devices at once, also those added later. Networks behind a device and exits are not included: each needs a door of its own."), sect("Doors and promises", doorList(t.key)),
      h("div", { className: "actions" }, h("button", { onclick: () => doorDialog(t.key) }, icon("plus"), "Open a door from here"), !doorsOf(t.key).length && h("button", { className: "remove", onclick: () => remove(t.key) }, "Take off the canvas"))];
    const head = h("h2", {}, icon(t.kind === "exit" ? "globe" : t.kind === "network" ? "networks" : t.look === "guest" ? "guest" : lookIcon(t.look)), t.name);
    if (t.kind !== "device") return [head, h("p", { className: "cv-state " + s.look }, t.real ? "In the network" : "Planned"),
      h("p", {}, t.kind === "exit" ? `Devices that a door allows send their internet traffic through ${t.via}.` : `${t.prefix} is reached through ${t.via}, for things that cannot run knock themselves.`),
      !t.real && builder(t), sect("Who may use it", doorList(t.key)),
      h("div", { className: "actions" }, t.real ? h("a", { className: "button", href: "#networks" }, "Manage on the Networks page") : h("button", { className: "remove", onclick: () => remove(t.key) }, "Take off the canvas"))];
    if (t.look === "guest") return [head, h("p", { className: "cv-state " + s.look }, s.text), h("p", {}, `A guest from outside. It may open ${t.real.guest}, and nothing else. No rule applies to it.`), h("div", { className: "actions" }, h("button", { onclick: () => k.deviceDrawer(t.name) }, "Details"))];
    const p = t.plan;
    return [head, h("p", { className: "cv-state " + s.look }, s.text),
      p && nameField(p.name, "Name", (name) => {
        if (name === p.name) return;
        const bad = validName(name) || (used().has(name) ? `Something is already named ${name}.` : "");
        if (bad) return say(bad, true);
        mark(); rename(p, name); changed();
      }),
      p ? choose("What it is", "look", LOOKS.map(([v, text]) => [v, text]), p.look || "laptop", null, { onchange: (e) => { mark(); p.look = e.target.value; changed(); } })
        : choose("Picture", "look", LOOKS.map(([v, text]) => [v, text]), t.look, null, { onchange: (e) => { plan.looks[t.real.id] = e.target.value; changed(); } }),
      h("p", {}, h("span", { className: "quiet" }, "Groups: "), t.groups.length ? h("span", { className: "chips" }, t.groups.map((g) => pill(M.byKey.get("g:" + g)))) : "none. Drag it into a group."),
      p && builder(t),
      trial?.access ? [sect([h("i", { className: "dot opens" }), p ? "Could open" : "Can open"], acc(opens, "to")), sect([h("i", { className: "dot opened" }), p ? "Could be opened by" : "Can be opened by"], acc(opened, "from"))] : null,
      sect("Doors and promises that name it", doorList(t.key)),
      h("div", { className: "actions" }, h("button", { onclick: () => doorDialog(t.key) }, icon("plus"), "Open a door from here"),
        t.real && h("button", { onclick: () => k.deviceDrawer(t.name) }, "Details"), t.real && h("button", { onclick: () => k.shareDialog(t.real) }, icon("share"), "Share with a guest"),
        h("button", { className: "remove", onclick: () => remove(t.key) }, t.real ? "Remove" : "Take off the canvas"))];
  }
  // builder is the one thing to do next for a planned thing.
  function builder(t) {
    if (building()) return h("p", { className: "cv-next" }, "It is a drawing so far. Create the network first, then add it.");
    if (t.kind === "device") return h("p", { className: "cv-next" }, t.plan.invite ? "Its link was made. It becomes real here when the device has used it." : "It is a drawing so far.", " ", h("button", { className: "main", onclick: () => realise(t.plan) }, t.plan.invite ? "Add it another way" : "Add it for real"));
    const via = M.things.find((x) => x.name === t.via);
    if (!via?.real) return h("p", { className: "cv-next" }, `It waits for ${t.via}, which is not on the network yet.`);
    return h("p", { className: "cv-next" }, "It is a drawing so far. ", h("button", { className: "main", onclick: (e) => k.addNetwork({ name: t.name, prefix: t.kind === "exit" ? "internet" : t.prefix, via: t.via }, e.target) }, "Add it for real"));
  }
  function inspectZone(z) {
    const fixed = [...z.members, ...z.also].some((t) => t.real) || st().invites.some((i) => i.groups?.includes(z.name)) || M.recs.some((r) => r.src === "rules" && !r.fresh && [...list(r.from), ...list(r.to)].includes("@" + z.name));
    return [h("h2", {}, icon("groups"), "@" + z.name), h("p", {}, "A group is a label. A door for a group is a door for every device in it, also those added later."),
      fixed ? h("p", { className: "quiet" }, "Its name is fixed, because devices, invites or signed rules already use it.") : nameField(z.name, "Name", (name) => {
        if (name === z.name) return;
        const bad = validName(name) || (M.zones.some((q) => q.name === name) ? `There is a group ${name} already.` : "");
        if (bad) return say(bad, true);
        mark();
        plan.groups = [...new Set(plan.groups.map((g) => (g === z.name ? name : g)).concat(name))];
        for (const x of plan.things) x.groups = x.groups.map((g) => (g === z.name ? name : g));
        plan.held = renameIn(plan.held, "@" + z.name, "@" + name);
        if (parse(k.rules.get()).some((r) => [...list(r.from), ...list(r.to)].includes("@" + z.name)) || k.rules.get().split("\n").some((l) => needWho(l) === "@" + z.name)) k.rules.set(renameIn(k.rules.get().split("\n"), "@" + z.name, "@" + name).join("\n"), true);
        plan.places["g:" + name] = plan.places[z.key];
        delete plan.places[z.key];
        picked = "g:" + name;
        changed();
      }),
      sect(`In it (${z.members.length + z.also.length})`, z.members.length + z.also.length ? h("span", { className: "chips" }, [...z.members, ...z.also].map(pill)) : h("p", { className: "quiet" }, "Nothing yet. Drag a device in.")),
      sect("Doors and promises", doorList(z.key)),
      h("div", { className: "actions" }, h("button", { onclick: () => doorDialog(z.key) }, icon("plus"), "Open a door from here"), h("button", { onclick: () => addDevice(z.name) }, icon("plus"), "Add a device to it"),
        h("button", { className: "remove", onclick: () => remove(z.key) }, "Take off the canvas"))];
  }
  function inspectDoor(e) {
    const r = e.rec, shared = list(r.from).length * list(r.to).length > 1, kp = kept(e);
    const custom = !SERVICES.some(([v]) => squash(v) === squash(r.what)) && r.what;
    return [h("h2", {}, icon(r.check ? (r.not ? "never" : "always") : "access"), r.check ? "A promise" : "A door"), h("p", { className: "cv-say" }, doorText(e), "."),
      h("p", { className: "cv-state " + (r.check ? (kp ? (kp.ok ? "on" : "bad") : "plan") : r.src === "held" ? "plan" : r.fresh ? "wait" : "on") }, doorState(e) || "Planned."),
      !r.check && [choose("What it opens", "what", [...SERVICES, ...(custom ? [[r.what, r.what]] : [])], custom ? r.what : SERVICES.find(([v]) => squash(v) === squash(r.what))?.[0], null, { onchange: (ev) => setDoor(e, { what: ev.target.value }) }),
        field("Until (optional)", "until", { type: "date", value: /^\d{4}-\d\d-\d\d$/.test(r.until ?? "") ? r.until : "", onchange: (ev) => setDoor(e, { until: ev.target.value }) }, "The last day it works.")],
      r.note && h("p", { className: "quiet" }, "Note: " + r.note),
      shared && h("p", { className: "quiet" }, "This line is one of several from the same rule. Changing it gives it a rule of its own."),
      h("p", { className: "quiet" }, "As text: ", h("code", {}, lineOf(r))),
      h("div", { className: "actions" }, !r.check && r.src === "rules" && !r.fresh && M.byKey.get(e.a)?.real && M.byKey.get(e.b)?.real && h("button", { onclick: () => k.explain(e.f, e.t) }, "Why is it open?"),
        h("button", { className: "remove", onclick: () => remove(e.key) }, r.check ? "Delete this promise" : "Close this door"))];
  }

  // The build list says what stands between the drawing and a working network.
  function buildList() {
    const s = st(), u = unsigned(), row = (look, title, text, act) => h("li", { className: look + (act && act.textContent.length > 8 ? " under" : "") }, h("span", { className: "mark" }, look === "done" ? icon("check") : look === "now" ? icon("plus") : icon("planned")), h("div", {}, h("strong", {}, title), text && h("p", {}, text)), act);
    const go = (text, act, main = true) => h("button", { type: "button", className: main ? "small main" : "small", onclick: act }, text);
    const rows = [], pd = plan.things.filter((t) => t.kind === "device"), pn = plan.things.filter((t) => t.kind !== "device");
    rows.push(building() ? row("now", "Create the network", s.problem ? "It was started and did not finish." : "One small server, and one command on this computer.", go("Show me how", createDialog))
      : row("done", `${s.network} exists`, `${plural(s.servers.length, "server")}, ${plural(s.devices.length, "device")}.`));
    for (const t of pd) {
      const d = !building() && same(t), by = d ? how(d.name) : "", via = d && by.startsWith("invite ") ? plan.things.find((x) => x.invite === by.slice(7)) : null;
      if (!d) continue;
      const came = via ? `It used the link you made for ${via.name}.` : by.startsWith("invite ") ? "It used an invite link that was not made on this canvas." : by ? `${by} let it in.` : "";
      const where = d.groups?.length ? `It is in ${showGroups(d.groups)}.` : "It is in no group.";
      rows.push(d.guest ? row("now", `A guest's device is called ${t.name}`, "Rules cannot name a guest. Rename the one you drew.", go("Show it", () => pick("p:" + t.id), false))
        : row("now", `Is this the ${t.name} you drew?`, `A device called ${t.name} is in the network. ${came} ${where} A name proves nothing, so the doors drawn for ${t.name} wait until you say so. If it is another device, rename the one you drew.`,
          go("Yes, it is", () => { mark(); join(t, d); changed(); })));
    }
    for (const t of pd) {
      if (!building() && same(t)) continue;
      // Its link was used under the name of something else that is drawn.
      const got = !building() && t.invite ? cameWith(t.invite) : null;
      if (got) rows.push(row("now", `The link for ${t.name} was used`, `By a device that calls itself ${got.name}, which is something else on the canvas, so the two stay apart. Remove that device and let it join again as ${t.name}, or rename what you drew.`, go("Show it", () => k.deviceDrawer(got.name), false)));
      else rows.push(row(building() ? "wait" : "now", `Add ${t.name}`, building() ? "After the network exists." : t.invite ? "Its link was made. Waiting for the device to use it." : `${t.groups.length ? "Into " + showGroups(t.groups) : "Into no group"}.`, !building() && go(t.invite ? "Another way" : "Add", () => realise(t), !t.invite)));
    }
    for (const [id, want] of Object.entries(plan.wants)) {
      const d = s.devices.find((x) => x.id === id);
      if (d) rows.push(row("now", `Put ${d.name} in ${showGroups(want.filter((g) => !(d.groups ?? []).includes(g)))}`, "It joined without the group it was drawn in.", go("Do it", () => regroup({ name: d.name, real: d }, want))));
    }
    for (const t of pn) {
      const via = s.devices.some((d) => d.name === t.via);
      rows.push(row(via ? "now" : "wait", `Add ${t.name}`, via ? (t.kind === "exit" ? `An exit through ${t.via}.` : `${t.prefix} through ${t.via}.`) : `After ${t.via} has joined.`, via && go("Add", (e) => k.addNetwork({ name: t.name, prefix: t.kind === "exit" ? "internet" : t.prefix, via: t.via }, e.target))));
    }
    const signed = M.recs.filter((r) => r.src === "rules" && !r.fresh), liveDoors = signed.length, promises = signed.filter((r) => r.check).length;
    if (u.added + u.removed) rows.push(row("now", "Sign the doors", [u.added && plural(u.added, "new line"), u.removed && plural(u.removed, "removed line")].filter(Boolean).join(" and ") + " not in effect yet.", go("Review and sign", (e) => review(e.target))));
    if (plan.held.length) {
      const names = [...new Set(M.recs.filter((r) => r.src === "held").flatMap((r) => [...list(r.from), ...list(r.to)]).filter((x) => plannedNames().has(x)))];
      rows.push(row("wait", plural(plan.held.length, "planned door or promise", "planned doors and promises"), building() ? "They can be signed once the network exists." : `Waiting for ${names.join(", ")}.`));
    }
    if (liveDoors && !(u.added + u.removed)) rows.push(row("done", [liveDoors > promises && plural(liveDoors - promises, "door"), promises && plural(promises, "promise")].filter(Boolean).join(" and ") + " in effect", "Every device enforces them itself."));
    const todo = rows.filter((r) => !r.classList.contains("done")).length;
    const problems = [...(trial?.problems ?? []), ...M.lost.map((l) => `A rule names ${l.name}, which is not on the canvas: ${lineOf(l.rec)}`)];
    const broken = (trial?.checks ?? []).filter((c) => !c.ok);
    return [h("h2", {}, icon("canvas"), building() ? "From drawing to network" : todo ? "Left to build" : "Built"),
      building() && nameField(plan.name || "home", "What the network is called", (name) => {
        if (name === plan.name) return;
        if (validName(name)) return say(validName(name), true);
        plan.name = name;
        changed();
      }),
      !rows.length || (boxes.size === 0 && building()) ? h("p", { className: "quiet" }, "Put something on the canvas, and this list says how to make it real, one step at a time.") : null,
      h("ol", { className: "cv-build" }, rows),
      !todo && !building() && h("p", { className: "quiet" }, "Everything drawn here is real. Add a device, a group or a door, and it shows up here as the next step."),
      problems.length > 0 && sect("Does not add up", h("ul", { className: "cv-problems" }, problems.map((p) => h("li", {}, p.replace(/^line \d+: /, ""))))),
      broken.length > 0 && sect("Promises that would break", h("ul", { className: "cv-problems" }, broken.map((c) => h("li", {}, c.why, " ", h("code", {}, c.text))))),
      sect("How to read the canvas", h("ul", { className: "cv-key" },
        h("li", {}, h("i", { className: "k" }), "A door in effect. The arrow shows who may open it."), h("li", {}, h("i", { className: "k new" }), "A door you drew that is not signed yet."),
        h("li", {}, h("i", { className: "k plan" }), "A planned door or thing. It exists only here."), h("li", {}, h("i", { className: "k no" }), "A promise: must never be possible."),
        h("li", {}, h("i", { className: "k frame" }), "A group, around the devices in it."), h("li", {}, h("i", { className: "k way" }), "The way to the server. It opens nothing."),
        h("li", {}, h("span", {}, "Nothing is open unless a door opens it. Drag from the ", h("b", {}, "+"), " on a device or a group to draw one."))))];
  }
  let sideKey = "";
  function inspect(force) {
    if (!M) return;
    const e = picked?.startsWith("e:") ? M.doors.find((x) => x.key === picked) : null, t = e ? null : M.byKey.get(picked);
    if (picked && !e && !t) picked = null;
    const key = JSON.stringify([picked, st(), plan, trial, k.rules.raw()]);
    if (key === sideKey || (!force && side.contains(document.activeElement) && document.activeElement.matches("input, select"))) return;
    sideKey = key;
    side.replaceChildren(...(e ? inspectDoor(e) : t ? (t.kind === "group" ? inspectZone(t) : inspectThing(t)) : buildList()).flat(4).filter(Boolean));
    side.classList.toggle("has", !!picked);
  }

  // --- The toolbar --------------------------------------------------------------

  function tools() {
    const u = unsigned(), n = u.added + u.removed;
    const b = (ic, text, act, { bare, ...props } = {}) => h("button", { type: "button", title: text, onclick: act, ...props }, icon(ic), bare ? null : h("span", {}, text));
    bar.replaceChildren(
      h("div", { className: "cv-set" }, b("devices", "Device", () => addDevice(M.byKey.get(picked)?.kind === "group" ? M.byKey.get(picked).name : ""), { title: "Add a device to the plan" }), b("groups", "Group", addGroup, { title: "Add a group" }),
        b("networks", "Network", () => addBehind(false), { title: "Add something that cannot run knock, such as a printer" }), b("globe", "Exit", () => addBehind(true), { title: "Add a way to the internet through a device" })),
      h("div", { className: "cv-set" }, b("door", "Draw a door", () => { tool = tool ? null : { from: picked && !picked.startsWith("e:") ? picked : null }; draw(); }, { "aria-pressed": String(!!tool), title: "Click who, then what it may open" })),
      h("div", { className: "cv-set" }, b("undo", "Undo", () => back(undone, redone), { bare: true, disabled: !undone.length, "aria-label": "Undo" }), b("redo", "Redo", () => back(redone, undone), { bare: true, disabled: !redone.length, "aria-label": "Redo" })),
      h("div", { className: "cv-set" }, b("zoomout", "Zoom out", () => zoom(1 / 1.2), { bare: true, "aria-label": "Zoom out" }), h("output", { title: "Zoom" }, Math.round(at.z * 100) + "%"), b("zoomin", "Zoom in", () => zoom(1.2), { bare: true, "aria-label": "Zoom in" }), b("fit", "Fit", () => { fit(); tools(); }, { bare: true, "aria-label": "Show everything", title: "Show everything" })),
      h("div", { className: "cv-set" }, b("overview", "Tidy up", tidyUp, { title: "Arrange everything as a network diagram: who opens on top, what is opened below" })),
      h("div", { className: "cv-set" }, b("template", "Blueprints", blueprints, { title: "Start from a ready-made network" })),
      h("div", { className: "cv-set end" }, h("small", { title: "The plan is a file on this computer. Nobody signs it and no server sees it." }, building() ? "A plan, kept on this computer" : n ? `${plural(n, "change")} not signed` : "All signed"),
        !building() && n > 0 && h("button", { type: "button", className: "main", onclick: (e) => review(e.target) }, "Review and sign")));
  }
  function emptyBoard() {
    const s = st();
    blank.replaceChildren(h("div", { className: "cv-start" }, h("h2", {}, building() ? "Draw the network you want" : "Draw what comes next"),
      h("p", {}, "Put your devices here, sort them into groups, and draw a door from one to another. Nothing is open unless a door opens it. When the drawing is right, the list on the right builds it with you, one step at a time."),
      h("div", { className: "choices" }, s.templates.map((t) => h("button", { type: "button", className: "choice", onclick: () => useBlueprint(t) }, icon("template"), h("strong", {}, t.name), h("span", {}, t.about)))),
      h("p", {}, "Or start empty: ", h("button", { type: "button", onclick: () => addDevice() }, icon("plus"), "Add your first device"))));
  }

  // sync redraws everything after the network or the plan changed.
  let loading;
  // The plan is read once, when the page starts, and with it the edits to the
  // rules that were not signed. Edits made on the page since then are newer.
  function load() {
    loading ??= api("plan").then((v) => {
      plan = v;
      if (typeof plan.draft === "string" && !building() && k.rules.raw() === undefined) k.rules.set(plan.draft, true);
      else if (!building() && k.rules.raw() !== undefined) plan.base = null;
      if (root.isConnected) sync(true);
    }, (e) => { loading = null; say(e.message, true); });
  }
  function sync(force) {
    if (!plan) return load();
    if (drag) return; // not under someone's hands
    if (!building()) {
      const was = k.rules.raw();
      based();
      tidy();
      if (k.rules.raw() !== was) save();
    }
    settle();
    tryRules();
    draw();
    tools();
    if (!boxes.size) emptyBoard();
    inspect(force);
  }

  // shown is called when the page has asked the program again. Mostly nothing
  // is new, and then nothing is redrawn: a button that is replaced while
  // someone presses it does not hear the press.
  let seen = "";
  function shown(force) {
    const now = JSON.stringify([st(), k.rules.raw() ?? null]);
    if (!force && plan && now === seen && world.childElementCount + blank.childElementCount > 0) return;
    seen = now;
    sync(force);
  }

  return {
    root,
    sync: shown,
    load,
    // keep is told that the rules were edited somewhere else on the page.
    keep() { if (plan) save(); },
    get busy() { return !!drag || unsaved; },
  };
}

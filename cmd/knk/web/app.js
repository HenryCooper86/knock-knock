import { ICONS } from "./icons.js";
import { makeCanvas } from "./canvas.js";
import { makeSetup } from "./setup.js";
import { makeWorkflows } from "./workflows.js";

// All text from the network is inserted as text, never as HTML.
const $ = (id) => document.getElementById(id);
function fill(e, props, children) {
  for (const [k, v] of Object.entries(props)) {
    if (k in e && k !== "list" && !(e instanceof SVGElement && typeof v !== "function")) e[k] = v;
    else e.setAttribute(k === "className" ? "class" : k, v);
  }
  e.append(...children.flat(4).filter((c) => c !== null && c !== undefined && c !== false && c !== ""));
  return e;
}
const h = (tag, props = {}, ...children) => fill(document.createElement(tag), props, children);
const svg = (tag, props = {}, ...children) => fill(document.createElementNS("http://www.w3.org/2000/svg", tag), props, children);

const shapes = (name) => ICONS[name].map(([tag, attrs]) => svg(tag, attrs));
const icon = (name, look = "") => svg("svg", { class: "icon " + look, viewBox: "0 0 24 24", "aria-hidden": "true" }, shapes(name));

// The address holds the key to this page. Keep it for reloads of this tab only
// and take it out of the address bar and history.
let arrived = false; // this page was just opened by the program
if (/^#[A-Z0-9]{20,}$/.test(location.hash)) {
  sessionStorage.setItem("token", location.hash.slice(1));
  history.replaceState(null, "", "/#overview");
  arrived = true;
}
const token = sessionStorage.getItem("token") ?? "";

async function api(path, body = {}) {
  let r;
  try {
    r = await fetch("/api/" + path, { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    throw new Error("The dashboard has stopped. Open knock again.");
  }
  const v = await r.json();
  // The admin key needs its passphrase, and nobody has given it.
  if (r.status === 423) throw Object.assign(new Error(v.error), { locked: true });
  if (!r.ok) throw Object.assign(new Error(v.error), { answered: true });
  // Signed and sent, but only as a proposal: nothing has changed yet.
  if (r.status === 202) throw Object.assign(new Error(v.proposed), { proposed: true });
  return v;
}

// say shows one message at a time. Problems stay until someone closes them.
let fading;
function say(text, bad = false) {
  clearTimeout(fading);
  if (!text) return $("toasts").replaceChildren();
  const t = h("div", { className: "toast" + (bad ? " bad" : "") }, icon(bad ? "info" : "check"), h("span", {}, text), h("button", { type: "button", className: "x", "aria-label": "Dismiss", onclick: () => say("") }, "×"));
  $("toasts").replaceChildren(t);
  if (!bad) fading = setTimeout(() => say(""), 12000);
}

let state, events = { head: "", list: [] }, asked = 0, busy = 0, stale = false;
function live(ok, answered = false) {
  const away = ok && state?.away;
  $("live").className = "live " + (ok && !away ? "ok" : "bad");
  $("live").textContent = away ? (few() ? "Too few servers" : "No server") : ok ? "Live" : "Not connected";
  $("live").title = away ? `${lack(" of the network")}. This page shows what this computer knew last, and keeps trying.` : ok ? `Checked ${new Date().toLocaleTimeString()}. This page updates by itself every few seconds.` : answered ? "What is wrong is in the message below." : "The page cannot reach the dashboard program.";
}
// few says that servers answer while no change can be made: more than half of
// them have to run. Whatever is the matter, lack says it in a few words.
const few = () => state.away?.waiting?.length > 0 && state.servers.length > 1;
const lack = (of = "") => (few() ? `Too few servers${of} answer` : state.away.waiting ? `The server${of} is not ready` : `No server${of} answers`);
// unheard counts the servers that do not answer, or that do if they are too few.
const unheard = (down) => (few() ? `${state.away.waiting.length} of ${state.servers.length} answer${state.away.waiting.length === 1 ? "s" : ""}` : state.away?.waiting ? "not ready" : `${down} not answering`);
// unsaid stands for what a device has not told. Without a server nobody knows.
const unsaid = () => h("span", { className: "quiet" }, state.away ? "not known" : "not said");
const asks = () => state.away && /^\s*require\b/m.test(state.policy);
const unasked = () => asks() && h("p", { className: "quiet" }, "What devices run is not known now, so the requirements in the rules are left out here.");
async function refresh(force = false) {
  const n = ++asked;
  busy++;
  try {
    const got = await api("state");
    if (n !== asked) return; // a newer answer is on its way
    // The history only changes when the log does.
    if (got.head !== events.head) events = { head: got.head, list: await api("activity") };
    if (n !== asked) return;
    state = got;
    landed();
    // The program says where a new page starts: on the canvas, if it was asked for.
    if (arrived) history.replaceState(null, "", "/#" + state.start);
    // Rules that were edited and not signed are kept with the canvas's plan.
    if (arrived) canvas.load();
    arrived = false;
    if (stale) say("");
    stale = false;
    locked("");
    live(true);
  } catch (e) {
    if (n !== asked) return;
    if (e.locked) return locked(e.message);
    stale = true;
    // A server answers and says no, or something else than before. What was on
    // the page for want of a server is not shown in place of that.
    if (state?.away && e.answered) {
      state = undefined;
      shown.view = "";
      $("dialog").close();
      $("warning").textContent = $("summary").textContent = "";
    }
    live(false, e.answered);
    if (!state && !lockedNow) $("view").replaceChildren();
    return say(e.message, true);
  } finally {
    busy--;
  }
  render(force);
}

// locked shows, in place of everything else, that the admin key needs its
// passphrase. Nothing of the network is on the page until it is given.
let lockedNow = false;
function locked(message) {
  const on = message !== "";
  if (on === lockedNow && on) return;
  lockedNow = on;
  document.body.classList.toggle("lockedout", on);
  if (!on) return;
  state = undefined;
  shown.view = "";
  $("dialog").close();
  $("view").replaceChildren(...setup.lockedView(message).flat(4).filter(Boolean));
}

// redraw replaces what is in box if it changed, and keeps what someone typed.
// It waits while they are typing, unless it is forced.
const shown = {};
const keyOf = (e) => JSON.stringify([e.closest("form")?.dataset.key ?? e.closest("tr")?.firstElementChild.textContent, e.name || e.getAttribute("aria-label") || e.textContent]);
function redraw(box, now, draw, force) {
  const at = box.contains(document.activeElement) ? document.activeElement : null;
  if (shown[box.id] === now || (!force && at?.matches("input, textarea, select"))) return;
  shown[box.id] = now;
  const typed = new Map([...box.querySelectorAll("form input, form select")].map((e) => [keyOf(e), e.value]));
  const focus = at && keyOf(at);
  box.replaceChildren(...draw().flat(4).filter(Boolean));
  for (const e of box.querySelectorAll("form input, form select")) if (typed.has(keyOf(e))) e.value = typed.get(keyOf(e));
  if (focus) [...box.querySelectorAll("a, button, input, textarea, select")].find((e) => keyOf(e) === focus)?.focus({ preventScroll: true });
}

// again plays an element's one-shot animation from its start.
function again(e, name) {
  if (!e) return;
  e.classList.remove(name);
  void e.getBoundingClientRect();
  e.classList.add(name);
  e.addEventListener("animationend", () => e.classList.remove(name), { once: true });
}

// run does something, says what happened and shows the result.
async function run(button, path, body, done) {
  button.disabled = true;
  try {
    const v = await api(path, body);
    $("dialog").close();
    const text = typeof done === "function" ? done(v) ?? "" : done;
    await refresh(true);
    say(text);
  } catch (e) {
    const place = $("dialog").open && $("dialog").querySelector(".alarm");
    if (e.proposed) {
      $("dialog").close();
      await refresh(true);
      say(e.message);
    } else if (place) place.textContent = e.message;
    else say(e.message, true);
  } finally {
    button.disabled = false;
  }
}

const groups = (s) => s.split(/[\s,]+/).map((g) => g.replace(/^@/, "")).filter(Boolean);
const showGroups = (gs) => (gs?.length ? gs.map((g) => "@" + g).join(" ") : "none");
const chips = (gs) => (gs?.length ? h("span", { className: "chips" }, gs.map((g) => h("a", { className: "chip", href: "#groups", title: `Group ${g}` }, "@" + g))) : h("span", { className: "quiet" }, "none"));
const when = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
function ago(t) {
  const s = (Date.now() - new Date(t)) / 1000;
  const text = s < 90 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${plural(Math.round(s / 3600), "hour")} ago` : s < 86400 * 30 ? `${plural(Math.round(s / 86400), "day")} ago` : when(t);
  return h("time", { dateTime: new Date(t).toISOString(), title: when(t) }, text);
}
// until says how long something still lasts.
function until(t) {
  const hours = (new Date(t) - Date.now()) / 3600e3;
  const text = hours <= 0 ? "expired" : hours < 1 ? "in under an hour" : hours < 48 ? `in ${plural(Math.round(hours), "hour")}` : `in ${Math.round(hours / 24)} days`;
  return h("span", { title: when(t), className: "nowrap " + (hours <= 0 ? "badText" : hours < 24 * 7 ? "warnText" : "") }, text);
}
const whenField = (text, name, hint) => field(text, name, { placeholder: "never", list: "whens" }, hint);
const whenList = () => h("datalist", { id: "whens" }, ["never", "24h", "7d", "30d", "90d", "365d"].map((v) => h("option", { value: v })));
const short = (key) => key.slice(0, 8) + "…" + key.slice(-4);

// A dialog can have a part that follows the network while it is open.
let liveDialog = null;
$("dialog").addEventListener("close", () => { liveDialog = null; });
function ask(title, ...content) {
  const d = $("dialog");
  liveDialog = null;
  d.className = "";
  d.replaceChildren(h("header", {}, h("h2", {}, title), h("button", { type: "button", className: "x", "aria-label": "Close", onclick: () => d.close() }, "×")), h("div", { className: "body" }, ...content.flat(4).filter(Boolean)));
  d.setAttribute("aria-label", title);
  if (!d.open) d.showModal();
  d.querySelector(".body").scrollTop = 0;
  return d;
}
const cancel = (text = "Cancel") => h("button", { type: "button", onclick: () => $("dialog").close() }, text);
const problem = () => h("p", { className: "alarm", role: "alert" });
const actions = (...buttons) => h("div", { className: "actions" }, buttons);

// sure asks before act. Its button works only after a moment, so that a double
// click, or a click on something that just moved, confirms nothing.
function sure(title, label, look, act, ...content) {
  const b = h("button", { className: look + " arming", disabled: true, onclick: () => act(b) }, label);
  setTimeout(() => { b.disabled = false; b.classList.remove("arming"); }, 700);
  ask(title, ...content, problem(), actions(b, cancel()));
}

// form calls submit with its fields' values, its button and a way to empty it.
function form(key, submit, ...children) {
  // A redraw may have replaced the form since it was sent.
  const clear = () => [...document.querySelectorAll("form")].find((x) => x.dataset.key === key)?.reset();
  const f = h("form", { onsubmit: (e) => {
    e.preventDefault();
    submit(Object.fromEntries(new FormData(f)), e.submitter ?? f.querySelector("button"), clear);
  } }, ...children);
  f.dataset.key = key;
  return f;
}
function field(text, name, props = {}, hint) {
  return h("label", {}, h("span", {}, text), h("input", { name, autocomplete: "off", spellcheck: false, ...props }), hint && h("small", {}, hint));
}
// choose is a field with a fixed set of answers: [value, text] pairs.
function choose(text, name, options, now, hint, props = {}) {
  return h("label", {}, h("span", {}, text), h("select", { name, ...props }, options.map(([v, t]) => h("option", { value: v, selected: v === now }, t))), hint && h("small", {}, hint));
}
function table(heads, rows, look = "") {
  return h("div", { className: "scroll" }, h("table", { className: "list " + look },
    h("thead", {}, h("tr", {}, heads.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c)))))));
}
const head = (title, about, ...acts) => h("header", { className: "head" }, h("div", {}, h("h1", {}, title), about && h("p", {}, about)), acts.length ? actions(acts) : null);
const card = (title, ...content) => h("section", { className: "card" }, title && h("h2", {}, title), content);
// A card whose heading has a button next to it.
const panel = (title, act, ...content) => h("section", { className: "card" }, h("div", { className: "cardhead" }, h("h2", {}, title), act), content);
const empty = (ic, title, text, ...acts) => h("div", { className: "empty" }, icon(ic), h("h3", {}, title), h("p", {}, text), acts.length ? actions(acts) : null);
const copy = (text, label = "Copy") => h("button", { type: "button", className: "small", onclick: async (e) => { await navigator.clipboard.writeText(text); e.target.textContent = "Copied"; setTimeout(() => { e.target.textContent = label; }, 1500); } }, label);
const command = (text) => h("div", { className: "command" }, h("code", {}, text), copy(text));
const add = (text, act) => h("button", { type: "button", className: "main", onclick: act }, icon("plus"), text);
// Every page says in plain words what it is for.
const help = (title, ...points) => h("aside", { className: "help" }, h("h2", {}, icon("info"), title), points.map((p) => (typeof p === "string" ? h("p", {}, p) : p)));
const cols = (body, side) => h("div", { className: "cols" }, h("div", { className: "col" }, body), h("div", { className: "col narrow" }, side));
// steps is a numbered list of things to do in order: [title, text, extra].
const steps = (list) => h("ol", { className: "steps" }, list.filter(Boolean).map(([title, text, ...more]) => h("li", {}, h("strong", {}, title), text && h("p", {}, text), more)));
const lede = (text) => h("p", { className: "lede" }, text);
// next tells what to do after something worked.
function next(title, ...content) {
  ask(title, ...content);
  $("dialog").classList.add("good");
}

function changes(list) {
  if (!list.length) return h("p", {}, "No device's access changes.");
  const most = 200;
  return h("div", {}, list.length > most && h("p", {}, `${list.length} pairs change. These are the first ${most}.`),
    table(["From", "To", "Gains", "Loses", "Can then open"], list.slice(0, most).map((c) => [c.from, c.to, c.gains ? h("span", { className: "gain" }, c.gains) : "–", c.loses ? h("span", { className: "loss" }, c.loses) : "–", c.result])));
}
function showChanges(title, list) {
  if (list.length) { ask(title, h("p", {}, "This changed access:"), changes(list), actions(cancel("Close"))); $("dialog").classList.add("wide"); }
}

// Everyday names for what a rule opens.
const SERVICES = [["any", "Everything"], ["tcp/80, tcp/443", "Websites"], ["tcp/22", "SSH (remote terminal)"], ["tcp/3389", "Remote desktop"], ["tcp/445", "File sharing"], ["tcp/631, tcp/9100", "Printing"], ["udp/53, tcp/53", "DNS (looking up names)"], ["icmp", "Ping"]];
const squash = (s) => s.replace(/\s/g, "").split(",").sort().join();
const whatText = (w) => SERVICES.find(([v]) => squash(v) === squash(w))?.[1] ?? w;
const whoText = (s) => s.split(",").map((x) => x.trim()).map((x) => (x === "*" ? "every device" : x)).join(", ");

let order = []; // people stay where they are while others arrive
function welcome(d) {
  next(`${d.name} is in`, lede(`Its address is ${d.ip}. Other devices will know it as ${d.name}.${state.network}.internal.${d.note ? " " + d.note : ""}`),
    steps([["Start it", "Run this on the device, and it connects.", command("sudo knk up")],
      ["Let it reach something", "A new device can open nothing until a rule allows it."]]),
    actions(h("button", { className: "main", onclick: () => { $("dialog").close(); writeRule({ from: d.name }); } }, "Write a rule for it"), cancel("Later")));
}
// showOffer marks the offered groups that are in a form's Groups field.
const showOffer = (f) => { for (const b of f.querySelectorAll(".offer .chip")) b.setAttribute("aria-pressed", String(groups(f.elements.groups.value).includes(b.value))); };
function drawWaiting() {
  const people = state.waiting.filter((w) => w.email), others = state.waiting.filter((w) => !w.email);
  order = [...order.filter((id) => people.some((w) => w.id === id)), ...people.map((w) => w.id).filter((id) => !order.includes(id))];
  people.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  const admitted = (d) => { welcome(d); return ""; };
  const more = (open) => h("details", { open }, h("summary", {}, "Groups and expiry"), h("div", { className: "row" }, field("Groups", "groups", { placeholder: "servers, web", oninput: (e) => showOffer(e.target.form) }, "Rules can name a group instead of each device."), whenField("Expires", "expires", "For a guest: 30d. Empty means never.")));
  // The provider's groups for the person who signed in. They are an offer:
  // a click puts one in the Groups field, where it can be seen and changed,
  // and nothing joins a group that the admin did not put there.
  const offer = (w) => w.offered?.length && h("div", { className: "offer" },
    h("span", {}, `${new URL(state.sign_in).host} has them in:`),
    h("span", { className: "chips" }, w.offered.map((g) => h("button", { type: "button", className: "chip", value: g, "aria-pressed": "false", title: `Put this device in @${g}`, onclick: (e) => {
      const input = e.target.form.elements.groups, now = groups(input.value);
      input.value = (now.includes(g) ? now.filter((x) => x !== g) : [...now, g]).join(", ");
      showOffer(e.target.form);
    } }, "@" + g))),
    h("small", {}, "Click the ones this device should join. It joins none by itself."));
  const letIn = (w) => (v) => sure(`Approve ${w.name}?`, `Approve ${w.name}`, "main", (b) => run(b, "approve-person", { id: w.id, email: w.email, groups: groups(v.groups), expires: v.expires.trim() }, admitted),
    h("p", {}, h("strong", {}, w.email), state.sign_in_by_code ? " signed in for this device, on it or by its code on another device, and becomes its owner." : " signed in for this device and becomes its owner."),
    h("p", {}, groups(v.groups).length ? `It joins ${showGroups(groups(v.groups))}.` : "It joins no groups.", v.expires.trim() && v.expires.trim() !== "never" ? ` It expires: ${v.expires.trim()}.` : " It never expires."));
  const names = others.map((w) => w.name);
  return [...people.map((w) => h("div", { className: "knocker" }, h("h2", {}, icon("bell"), `${w.name} is waiting for approval`),
    form(w.id, letIn(w), h("p", { className: "signed" }, h("strong", {}, w.email), state.sign_in_by_code ? ` signed in for it with ${new URL(state.sign_in).host}, on it or by its code on another device` : ` signed in for it with ${new URL(state.sign_in).host}`), offer(w), more(!!w.offered?.length), h("button", { className: "main" }, "Approve")))),
  others.length && h("div", { className: "knocker" }, h("h2", {}, icon("bell"), names.length === 1 ? `${names[0]} is waiting for approval` : `${names.length} devices are waiting for approval: ${names.join(", ")}`),
    h("p", {}, "Type the code shown on the device itself. A name proves nothing, because anyone can choose it."),
    others.filter((w) => w.problem).map((w) => h("p", {}, `${w.name}: the sign-in does not count, because ${w.problem}.`)),
    form("code", (v, b, clear) => run(b, "approve", { code: v.code, groups: groups(v.groups), expires: v.expires.trim() }, (d) => { clear(); return admitted(d); }),
      h("div", { className: "row" }, field("Code on the device", "code", { className: "code", required: true, placeholder: "XXXX-XXXX-XXXX-XXXX", maxLength: 24 }), h("button", { className: "main" }, "Approve")), more())), whenList()];
}

// Adding a device, one step at a time.
function addDevice() {
  const choice = (ic, title, text, act) => h("button", { type: "button", className: "choice", onclick: act }, icon(ic), h("strong", {}, title), h("span", {}, text));
  ask("Add a device", lede("A device is anything that runs knock: a laptop, a phone, a server. Adding one takes about a minute, and it can reach nothing until a rule allows it."),
    h("div", { className: "choices" },
      choice("computer", "This computer", "The one you are sitting at. It lets itself in.", () => { $("dialog").close(); location.hash = "here"; }),
      choice("devices", "Another device I have here", "Open knock on it, then approve it on this page.", joinHere),
      choice("invites", "Send a link instead", "For someone else's device, or to add several at once.", inviteDialog)),
    actions(cancel()));
}
// A link as a QR code, for the knock app on a phone. It is drawn on this
// computer, when asked for: the squares come from knock itself.
function forPhone(link) {
  const place = h("div", { className: "qr" });
  let asked = false;
  return h("details", { className: "term", ontoggle: async (e) => {
    if (!e.target.open || asked) return;
    asked = true;
    try {
      const { rows } = await api("qr", { link }), n = rows.length, edge = 4;
      // One stroke for each run of dark squares in a row.
      let d = "";
      rows.forEach((row, y) => { for (const m of row.matchAll(/1+/g)) d += `M${m.index + edge} ${y + edge + 0.5}h${m[0].length}`; });
      place.replaceChildren(svg("svg", { viewBox: `0 0 ${n + 2 * edge} ${n + 2 * edge}`, role: "img", "aria-label": "The link as a QR code" }, svg("path", { d })),
        h("p", { className: "quiet" }, "In the knock app, choose Scan a code and point the phone at this."));
    } catch (err) {
      asked = false;
      place.replaceChildren(h("p", { className: "warnText" }, err.message));
    }
  } }, h("summary", {}, "Or scan it with a phone"), place);
}
// How a device joins: from its own knock window, or from a terminal.
const terminal = (...commands) => h("details", { className: "term" }, h("summary", {}, "Or in a terminal"), commands.map(command));
const onDevice = (who, name) => [who === "they" ? "On their device" : "On the device", `${who === "they" ? "They open" : "Open"} knock, choose Connect this computer, and paste the link when a window asks for it.`, terminal(`sudo knk join ${name ? `--name ${name} ` : ""}-`, "sudo knk service install")];
function joinHere() {
  const box = h("div", { className: "waitbox" });
  let last;
  const draw = () => {
    const now = JSON.stringify(state.waiting);
    if (now === last || box.contains(document.activeElement) && document.activeElement.matches("input")) return;
    last = now;
    box.replaceChildren(...(state.waiting.length ? drawWaiting() : [h("p", { className: "pending" }, h("span", { className: "spinner" }), "Waiting for the device to knock. This page notices by itself.")]).flat(4).filter(Boolean));
  };
  ask("Add a device you have here", steps([
    ["Put knock on the device", "Copy the program, knk, to it. It runs on Linux and macOS."],
    ["Open knock on it and choose Connect this computer", "A window asks for a link. Give it this one, which is not a secret.", h("div", { className: "command plain" }, h("code", {}, state.join_link), copy(state.join_link)),
      forPhone(state.join_link), terminal("sudo knk join " + state.join_link, "sudo knk service install")],
    ["Approve", state.sign_in ? "It appears here once its owner has signed in." : "The device shows a code. Type it here: it proves that this is the device in front of you.", box],
  ]), actions(h("button", { type: "button", onclick: addDevice }, "Back"), cancel("Close")));
  $("dialog").classList.add("wide");
  liveDialog = draw;
  draw();
}
function inviteDialog() {
  ask("Send an invite link", lede("Whoever opens the link on a device can add that device, without you approving it. So send it privately, and let it expire soon."),
    form("invite", async (v, b) => {
      let made;
      await run(b, "invite", { uses: Number(v.uses), hours: Number(v.hours), groups: groups(v.groups), devices: v.devices.trim() }, (x) => { made = x; });
      if (!made) return;
      next("Your invite link", lede("It is shown only once. Send it to the person, by a private channel."),
        h("code", { className: "secret" }, made.link), forPhone(made.link),
        steps([onDevice("you")]),
        actions(h("button", { className: "main", onclick: async (e) => { await navigator.clipboard.writeText(made.link); e.target.textContent = "Copied"; } }, "Copy link"), cancel("Done")));
    },
    h("div", { className: "row" }, field("How many devices can use it", "uses", { type: "number", min: 1, max: 1000, value: 1, required: true }),
      field("Hours until the link stops working", "hours", { type: "number", min: 1, max: 8760, value: 24, required: true })),
    h("details", {}, h("summary", {}, "Groups and expiry"),
      field("Groups", "groups", { list: "groupnames" }, "Every device that uses the link joins these, so that rules for the group apply to it at once."),
      whenField("Its devices expire", "devices", "For contractors and guests: 30d, or a last day such as 2027-01-10.")), whenList(),
    h("datalist", { id: "groupnames" }, groupNames().map((g) => h("option", { value: g }))), problem(),
    actions(h("button", { className: "main" }, "Create link"), cancel())));
}
const groupNames = () => [...new Set(state.devices.flatMap((d) => d.groups ?? []))].sort();

function why(v) {
  return v.rules.length ? h("ol", { className: "because" }, v.rules.map((r) => h("li", {}, h("span", { className: "quiet" }, `Rule ${r.number}`), h("code", {}, r.text)))) : null;
}
const doubtful = (from) => h("p", { className: "banner note" }, `The rules also ask something of what ${from} runs, and that is not known now. If it does not meet it, it opens nothing.`);
async function explain(from, to) {
  try {
    const v = await api("explain", { from, to });
    const lacks = v.unmet?.length > 0;
    ask(`${from} to ${to}`, h("p", { className: v.allow ? "verdict yes" : "verdict no" }, v.allow ? `${from} can open ${v.allow === "any" ? "everything" : v.allow} on ${to}.` : `${from} cannot open anything on ${to}.`),
      lacks && [h("p", {}, `${from} does not meet a requirement, so it opens nothing anywhere until it does. It must run:`), h("ul", {}, v.unmet.map((u) => h("li", {}, u))), h("p", { className: "quiet" }, "That is what the device last said about itself.")],
      v.unsure && doubtful(from),
      v.rules.length ? h("p", {}, lacks ? "Once it does, these apply:" : "Because of:") : null, why(v),
      actions(h("button", { onclick: () => { $("dialog").close(); location.hash = "rules"; } }, "Edit rules"), cancel("Close")));
  } catch (e) {
    say(e.message, true);
  }
}

// What a device's state means, in one word for a dot and a phrase for people.
function status(d) {
  if (d.expired) return { look: "gone", text: "Expired", seen: d.expires };
  if (d.forked) return { look: "bad", text: "Has a different history" };
  if (d.ahead) return { look: "bad", text: "Has changes this page has not received" };
  if (state.away) return { look: "off", text: "Not known now" };
  if (d.online) return d.behind ? { look: "wait", text: "Online, waiting for the latest change" } : { look: "on", text: "Online" };
  return { look: "off", text: d.seen ? "Offline" : "Not seen yet", seen: d.seen };
}
const dot = (d) => { const s = status(d); return h("span", { className: "state " + s.look }, s.text, s.seen && [", ", ago(s.seen)]); };

// Which picture a device gets is a guess from its name, and failing that from
// the system it runs. A wrong guess costs nothing: it is only a picture.
const PICTURES = [["devices", /laptop|book/], ["phone", /phone|pixel|mobile/], ["tablet", /tablet|ipad/], ["tv", /tv|media|kodi|plex|cast/], ["storage", /nas|storage|backup|disk/], ["printer", /print/],
  ["router", /gw|gateway|router|exit|relay/], ["computer", /desktop|workstation|imac|tower|\bpc\b/], ["servers", /server|srv|db|sql|web|api|pi\b|node|host|vps|vm\b/]];
const pictureOf = (d) => PICTURES.find(([, re]) => re.test(d.name.toLowerCase()))?.[0] ?? { ios: "phone", android: "phone", linux: "servers" }[d.system] ?? "devices";
const zoneName = (d) => (d.groups?.length ? "@" + d.groups[0] : d.guest ? "guests" : "no group");

// The card that says who a device is, where a pointer rests on it.
function deviceCard(d, world = state) {
  const out = (world.access ?? []).filter((a) => a.from === d.name), into = (world.access ?? []).filter((a) => a.to === d.name);
  const few = (list, key) => (list.length ? h("span", { className: "chips" }, list.slice(0, 4).map((a) => h("span", { className: "chip" }, a[key])), list.length > 4 && h("span", { className: "quiet" }, `and ${list.length - 4} more`)) : h("span", { className: "quiet" }, "nothing"));
  const row = (k, v) => v && h("div", {}, h("dt", {}, k), h("dd", {}, v));
  const s = world === state ? status(d) : null, path = world === state && setup.pathTo(d.name);
  return h("div", { className: "who" }, h("p", { className: "whose" }, icon(pictureOf(d)), h("strong", {}, d.name), h("span", { className: "num" }, d.ip)),
    h("dl", {}, s && row("Status", h("span", { className: "state " + s.look }, s.text)), world === state && row("Owner", d.owner ?? (d.guest ? "A guest from outside" : "Nobody signed in")),
      row("Groups", d.groups?.length ? showGroups(d.groups) : "none"), d.guest ? row("May open", d.guest) : row("Can open", few(out, "to")), !d.guest && row("Opened by", few(into, "from")), path && row("From here", path)));
}

// The map is a network diagram of cards, one for each group, with its devices
// and the networks behind them. Where devices of two cards have an open door
// between them, one line joins the cards and names both, however many doors
// it stands for: who opens what on which device is in the list behind it.
// The lines run in the gaps between the rows of cards and never over a card.
// The page may set no styles, so the gaps are elements whose size is an
// attribute, and the lines are drawn once the cards have been measured.
const zoneTitle = (label) => { const s = label.replace(/^@/, ""); return s[0].toUpperCase() + s.slice(1); };
const briefly = (d) => ({ on: "Online", wait: "Syncing", bad: "Check", gone: "Expired" })[status(d).look] ?? (state.away ? "Not known" : d.seen ? "Offline" : "Not seen");
const lettering = document.createElement("canvas").getContext("2d");
// A corner of a line is rounded, as far as the line is long enough for it.
const bent = (points) => {
  const p = points.filter((q, i) => !i || q[0] !== points[i - 1][0] || q[1] !== points[i - 1][1]);
  let d = `M${p[0][0].toFixed(1)} ${p[0][1].toFixed(1)}`;
  for (let i = 1; i < p.length - 1; i++) {
    const [ax, ay] = p[i - 1], [x, y] = p[i], [bx, by] = p[i + 1], la = Math.hypot(x - ax, y - ay), lb = Math.hypot(bx - x, by - y), r = Math.min(8, la / 2, lb / 2);
    d += `L${(x - ((x - ax) / la) * r).toFixed(1)} ${(y - ((y - ay) / la) * r).toFixed(1)}Q${x.toFixed(1)} ${y.toFixed(1)} ${(x + ((bx - x) / lb) * r).toFixed(1)} ${(y + ((by - y) / lb) * r).toFixed(1)}`;
  }
  return d + `L${p.at(-1)[0].toFixed(1)} ${p.at(-1)[1].toFixed(1)}`;
};

// The doors a line stands for, and the way to why each of them is open.
function doorsBetween(title, doors) {
  ask(title, h("p", { className: "quiet" }, doors.length === 1 ? "One allowed connection. A rule allows it." : `${doors.length} allowed connections. Each is there because of a rule.`),
    h("ul", { className: "doors" }, doors.map((a) => h("li", {}, h("span", {}, h("strong", {}, a.from), " can open ", h("em", {}, a.allow === "any" ? "everything" : a.allow), " on ", h("strong", {}, a.to)),
      h("button", { type: "button", className: "link", onclick: () => explain(a.from, a.to) }, "Why")))),
    actions(h("button", { onclick: () => { $("dialog").close(); location.hash = "rules"; } }, "Edit rules"), cancel("Close")));
}

// map draws world: the network as it is, or as it was. then says what is new in
// a picture of the past, and such a picture answers no clicks, because why a
// door is open and what a device runs are known only for today.
function map(world = state, then = null) {
  const now = new Map(world.devices.map((d) => [d.name, d])), today = new Map(state.devices.map((d) => [d.name, d]));
  // In a picture of the past a device stands where it stands today, so that
  // little moves while the clock runs. One that has left since keeps the place
  // it had when it was last seen.
  const names = then ? [...new Set([...state.devices.map((d) => d.name), ...then.ever])] : world.devices.map((d) => d.name);
  const zoneOf = (name) => (now.has(name) ? zoneName(now.get(name)) : today.has(name) ? zoneName(today.get(name)) : then?.where.get(name) ?? "no group");
  // A network behind a device is in the card of that device.
  const behind = {};
  for (const r of then ? [...world.routes, ...state.routes.filter((r) => !world.routes.some((x) => x.name === r.name))] : world.routes) (behind[r.via] ??= []).push(r);
  const zones = new Map(), home = new Map();
  for (const name of names) {
    const z = zoneOf(name);
    if (!zones.has(z)) zones.set(z, { label: z, devices: [], nets: [] });
    zones.get(z).devices.push({ name, d: now.get(name) });
    home.set(name, z);
    for (const r of behind[name] ?? []) { zones.get(z).nets.push({ name: r.name, r: world.routes.find((x) => x.name === r.name) }); home.set(r.name, z); }
  }
  const order = [...zones.values()].sort((a, b) => (a.label[0] !== "@") - (b.label[0] !== "@"));
  const at = new Map(order.map((z, i) => [z.label, i]));

  // The doors, gathered by the two cards they join. In a picture of the past
  // the doors of today keep their room, so that the cards stay where they are.
  const links = new Map(), inside = new Map();
  const gather = (list, drawn) => {
    for (const a of list) {
      const za = home.get(a.from), zb = home.get(a.to);
      if (!za || !zb) continue;
      if (za === zb) { if (drawn) inside.set(za, [...(inside.get(za) ?? []), a]); continue; }
      const [i, j] = [at.get(za), at.get(zb)].sort((x, y) => x - y), key = i + "/" + j;
      if (!links.has(key)) links.set(key, { i, j, doors: [], drawn: false });
      if (drawn) { links.get(key).doors.push(a); links.get(key).drawn = true; }
    }
  };
  gather(world.access, true);
  if (then) gather(state.access, false);
  const alive = (name) => { const d = now.get(name); return d ? d.online && !d.expired : home.has(name); };
  const short = (s) => (s.length > 15 ? s.slice(0, 14) + "…" : s);
  for (const l of links.values()) {
    const a = l.doors.some((d) => home.get(d.from) === order[l.i].label), b = l.doors.some((d) => home.get(d.from) === order[l.j].label);
    const ni = short(order[l.i].label.replace(/^@/, "")), nj = short(order[l.j].label.replace(/^@/, ""));
    l.both = a && b;
    l.back = !a && b; // the doors are opened from the second card
    l.text = l.both ? `${ni} and ${nj}` : l.back ? `${nj} to ${ni}` : `${ni} to ${nj}`;
    l.from = order[l.back ? l.j : l.i].label;
    l.to = order[l.back ? l.i : l.j].label;
    l.title = l.both ? `${l.from} and ${l.to}` : `${l.from} to ${l.to}`;
    l.names = [...new Set(l.doors.flatMap((d) => [d.from, d.to]))];
  }
  const arrow = (both) => (both ? "M11 13H29M14 10l-3 3l3 3M26 10l3 3l-3 3" : "M11 13H29M26 10l3 3l-3 3");

  const box = h("div", { className: "netmap" + (then ? " past" : "") });
  // Pointing at a device, or at a line, leaves lit only what goes with it.
  const light = (names, line) => {
    box.classList.toggle("lit", !!names);
    for (const g of box.querySelectorAll(".conn")) g.classList.toggle("on", !!names && (line ? g === line : g.dataset.ends.split(" ").some((n) => names.has(n))));
    for (const el of box.querySelectorAll("[data-name]")) el.classList.toggle("on", !!names && names.has(el.dataset.name));
  };
  const near = (name) => new Set([name, ...world.access.filter((a) => a.from === name || a.to === name).flatMap((a) => [a.from, a.to])]);

  const CAP = 6;
  const cards = order.map((z) => {
    const there = z.devices.filter((t) => t.d), nets = z.nets.filter((t) => t.r), online = there.filter((t) => t.d.online && !t.d.expired).length;
    const shown = z.devices.length > CAP + 1 ? z.devices.slice(0, CAP) : z.devices, more = there.length - shown.filter((t) => t.d).length;
    const row = (t) => {
      // A device that was not there yet keeps its line, so the card does not grow while the clock runs.
      if (!t.d) return h("li", { className: "dev absent", "aria-hidden": "true" }, h("div", { className: "it" }, icon("devices"), h("span", { className: "nm" }, t.name)));
      const name = t.name, look = then ? (t.d.expired ? "gone" : "then") : status(t.d).look;
      const li = h("li", { className: `dev ${look}` + (then?.born.has(name) ? " born" : ""), "data-name": name });
      const who = () => { if (!li.querySelector(".who")) li.append(deviceCard(t.d, world)); light(near(name)); };
      const inner = [icon(pictureOf(t.d)), h("span", { className: "nm" }, name), h("span", { className: "st " + look }, then ? (t.d.expired ? "Expired" : "") : briefly(t.d))];
      li.append(then ? h("div", { className: "it", onmouseenter: who, onmouseleave: () => light() }, inner)
        : h("button", { type: "button", className: "it", title: status(t.d).text, "aria-label": `${name}, ${status(t.d).text}. Show details.`, onclick: () => deviceDrawer(name), onmouseenter: who, onmouseleave: () => light(), onfocus: who, onblur: () => light() }, inner));
      return li;
    };
    const net = (t) => {
      // A network that was not there yet keeps its place, as a device does.
      if (!t.r) return h("span", { className: "chip net absent", "aria-hidden": "true" }, icon("networks"), t.name);
      const text = [icon(t.r.exit ? "exit" : "networks"), t.name], about = t.r.exit ? "the internet" : t.r.prefix;
      return then ? h("span", { className: "chip net", "data-name": t.name, title: about, onmouseenter: () => light(near(t.name)), onmouseleave: () => light() }, text)
        : h("button", { type: "button", className: "chip net", "data-name": t.name, title: about, "aria-label": `Network ${t.name}, ${about}, through ${routers(t.r).join(", then ")}`, onclick: () => { location.hash = "networks"; },
          onmouseenter: () => light(near(t.name)), onmouseleave: () => light(), onfocus: () => light(near(t.name)), onblur: () => light() }, text);
    };
    const own = inside.get(z.label) ?? [];
    return h("section", { className: "zonecard" + (there.length || nets.length ? "" : " absent"), "aria-label": z.label },
      h("span", { className: "tag" }, icon(z.label[0] === "@" ? "groups" : z.label === "guests" ? "guest" : "devices"), z.label),
      h("h3", {}, zoneTitle(z.label)),
      h("p", { className: "sub" }, plural(there.length, "device"), nets.length > 0 && `, ${plural(nets.length, "network")}`),
      h("p", { className: "label" }, h("span", {}, "Devices"), !then && !state.away && h("span", {}, online === there.length ? "all online" : `${online} of ${there.length} online`)),
      h("ul", { className: "devs" }, shown.map(row), more > 0 && h("li", { className: "dev more" }, then ? h("div", { className: "it" }, `and ${more} more`) : h("a", { className: "it", href: "#devices" }, `and ${more} more`))),
      z.nets.length > 0 && [h("p", { className: "label" + (nets.length ? "" : " absent") }, h("span", {}, "Networks behind them")), h("div", { className: "nets" }, z.nets.map(net))],
      own.length > 0 && (then ? h("p", { className: "within" }, icon("door"), `${plural(own.length, "connection")} inside`)
        : h("button", { type: "button", className: "within", onclick: () => doorsBetween(`Inside ${z.label}`, own) }, icon("door"), `${plural(own.length, "connection")} inside`)));
  });

  // The server only passes signed changes on. It stands apart, joined to nothing.
  const down = state.servers.filter((s) => !s.working).length, servers = then || state.servers.length === 1 ? "the server" : `${state.servers.length} servers`;
  const about = [h("span", { className: "lamp" }), icon("servers"), h("span", {}, servers), h("small", {}, "passes signed changes on, holds no key")];
  const top = h("div", { className: "maptop" }, then ? h("span", { className: "srv" }, about)
    : h("button", { type: "button", className: "srv" + (down ? " bad" : ""), "aria-label": `${plural(state.servers.length, "server")}, ${down ? unheard(down) : "answering"}. A server passes signed changes on and holds no key. Show the servers.`, onclick: () => { location.hash = "servers"; } }, about));

  const wires = svg("svg", { class: "wires" });
  const GAP = 14, MIN = 178, LANE = 34, PILL = 26, PAD = 18;
  let rows = [], chans = [], plan = null, drawn = "";
  // arrange puts the cards in rows for a width, and gives each line its way.
  const arrange = (W) => {
    const cols = Math.max(1, Math.min(cards.length, Math.floor((W + GAP) / (MIN + GAP)))), count = Math.ceil(cards.length / cols);
    const rowOf = (i) => Math.floor(i / cols), colOf = (i) => i % cols;
    // In one column there is no room for lines beside the cards. Each card
    // then names the groups it has doors with, and the lines are left out.
    for (const c of cards) c.querySelector(".links")?.remove();
    if (cols === 1) cards.forEach((card, i) => {
      const mine = [...links.values()].filter((l) => l.i === i || l.j === i);
      const chip = (l) => {
        const other = order[l.i === i ? l.j : l.i].label, word = l.both ? "with " : order[i].label === l.from ? "to " : "from ";
        const inner = [svg("svg", { viewBox: "0 0 40 26", "aria-hidden": "true" }, svg("rect", { class: "ico", x: 4, y: 4, width: 32, height: 18, rx: 5 }), svg("path", { class: "arrow", d: l.both || order[i].label === l.from ? arrow(l.both) : "M29 13H11M14 10l-3 3l3 3" })), word + other];
        if (!l.drawn) return h("span", { className: "chip joins absent", "aria-hidden": "true" }, inner);
        return then ? h("span", { className: "chip joins" + (l.doors.some((a) => then.fresh.has(a.from + "/" + a.to)) ? " fresh" : "") }, inner)
          : h("button", { type: "button", className: "chip joins", "aria-label": `${l.title}: ${plural(l.doors.length, "connection")}. Show them.`, onclick: () => doorsBetween(l.title, l.doors) }, inner);
      };
      if (mine.length) card.append(h("div", { className: "links" }, h("p", { className: "label" + (mine.some((l) => l.drawn) ? "" : " absent") }, h("span", {}, "Connections to other groups")), h("div", { className: "nets" }, mine.map(chip))));
    });
    const list = cols === 1 ? [] : [...links.values()].map((l) => ({ ...l, far: rowOf(l.j) - rowOf(l.i) > 1 }));
    // A line between cards that are not in neighbouring rows goes around, down the left side.
    const far = list.filter((l) => l.far).sort((a, b) => (rowOf(a.j) - rowOf(a.i)) - (rowOf(b.j) - rowOf(b.i)));
    const G = far.length ? 12 + 10 * far.length : 0, cw = (W - G - (cols - 1) * GAP) / cols, mid = (i) => G + colOf(i) * (cw + GAP) + cw / 2;
    far.forEach((l, n) => { l.gx = G - 8 - 10 * n; });
    // Where each line leaves and enters a card: side by side along its edge,
    // in the order that makes the fewest lines cross.
    const ports = new Map();
    const port = (card, edge, l, rank) => { const k = card + edge; if (!ports.has(k)) ports.set(k, []); ports.get(k).push({ l, rank }); };
    for (const l of list) {
      const same = rowOf(l.i) === rowOf(l.j), xi = mid(l.i), xj = mid(l.j);
      // From a bottom edge: first the lines that go around, then those to the left, the nearest first, then those to the row below, then those to the right, the furthest first.
      port(l.i, "b", l, l.far ? -1e6 + l.gx : same ? 1e6 - xj : xj - xi);
      if (same) port(l.j, "b", l, -1e6 - xi + 2e5);
      else port(l.j, "t", l, l.far ? -1e6 : xi);
    }
    for (const [k, list] of ports) {
      list.sort((a, b) => a.rank - b.rank);
      // A card has its tag on the left of its upper edge, so lines enter that edge further right.
      const upper = k.endsWith("t"), room = upper ? cw * 0.5 : cw - 40, step = list.length > 1 ? Math.min(16, room / (list.length - 1)) : 0, c = mid(parseInt(k)) + (upper ? cw * 0.2 : 0);
      list.forEach((p, n) => { (p.l.x ??= {})[k] = c + (n - (list.length - 1) / 2) * step; });
    }
    // Each gap between rows has lanes. A line takes the first lane that is free along its length.
    lettering.font = `500 12px ${getComputedStyle(document.body).fontFamily}`;
    const lanes = Array.from({ length: count }, () => []);
    const take = (ch, lo, hi) => { const free = lanes[ch].findIndex((used) => used.every(([a, b]) => hi < a || lo > b)); const n = free < 0 ? lanes[ch].push([]) - 1 : free; lanes[ch][n].push([lo, hi]); return n; };
    const order2 = [...list].sort((a, b) => (rowOf(a.i) !== rowOf(a.j)) - (rowOf(b.i) !== rowOf(b.j)) || Math.abs(mid(a.j) - mid(a.i)) - Math.abs(mid(b.j) - mid(b.i)));
    for (const l of order2) {
      l.pw = Math.min(W - 4, 46 + Math.ceil(lettering.measureText(l.text).width) + 12);
      const xi = l.x[l.i + "b"], xj = l.x[l.j + (rowOf(l.i) === rowOf(l.j) ? "b" : "t")], ch = rowOf(l.i);
      const to = l.far ? l.gx : xj;
      l.px = Math.max(l.pw / 2 + 2, Math.min(W - l.pw / 2 - 2, (xi + to) / 2));
      l.lane = take(ch, Math.min(xi, to, l.px - l.pw / 2) - 8, Math.max(xi, to, l.px + l.pw / 2) + 8);
      if (l.far) l.lane2 = take(rowOf(l.j) - 1, Math.min(l.gx, xj) - 8, Math.max(l.gx, xj) + 8);
    }
    // A label stands on its own line, and not over a line that only passes:
    // it slides along until it covers none, if there is room for that.
    const passing = Array.from({ length: count }, () => []);
    for (const l of list) {
      const ri = rowOf(l.i), rj = rowOf(l.j), same = ri === rj;
      passing[ri].push({ l, x: l.x[l.i + "b"], from: 0, to: l.lane });
      if (same) passing[ri].push({ l, x: l.x[l.j + "b"], from: 0, to: l.lane });
      else if (!l.far) passing[ri].push({ l, x: l.x[l.j + "t"], from: l.lane, to: Infinity });
      else {
        passing[ri].push({ l, x: l.gx, from: l.lane, to: Infinity });
        for (let c = ri + 1; c < rj - 1; c++) passing[c].push({ l, x: l.gx, from: 0, to: Infinity });
        passing[rj - 1].push({ l, x: l.gx, from: 0, to: l.lane2 }, { l, x: l.x[l.j + "t"], from: l.lane2, to: Infinity });
      }
    }
    for (const l of list) {
      const ch = rowOf(l.i), xi = l.x[l.i + "b"], to = l.far ? l.gx : l.x[l.j + (rowOf(l.i) === rowOf(l.j) ? "b" : "t")];
      const lo = Math.min(xi, to) + l.pw / 2, hi = Math.max(xi, to) - l.pw / 2;
      const others = passing[ch].filter((v) => v.l !== l && v.from <= l.lane && l.lane <= v.to).map((v) => v.x);
      const clear = (x) => others.every((o) => o < x - l.pw / 2 - 5 || o > x + l.pw / 2 + 5);
      for (let off = 0; hi > lo && off <= hi - lo && !clear(l.px); off += 6) {
        const found = [l.px + off, l.px - off].find((x) => x >= lo && x <= hi && clear(x));
        if (found !== undefined) l.px = found;
      }
    }
    // Build the rows and the gaps between them.
    rows = []; chans = [];
    const parts = [top];
    for (let r = 0; r < count; r++) {
      const row = h("div", { className: "maprow" }, G > 0 && svg("svg", { class: "gut", width: G - GAP, height: 1 }), cards.slice(r * cols, (r + 1) * cols),
        count > 1 && Array.from({ length: Math.max(0, (r + 1) * cols - cards.length) }, () => h("div", { className: "zonecard blank" })));
      const n = lanes[r].length, last = r === count - 1, tall = n ? 2 * PAD + PILL + (n - 1) * LANE + (last ? 0 : 8) : last ? 0 : GAP + 8; // a card below has its tag on its upper edge
      const chan = svg("svg", { class: "chan", width: 1, height: tall });
      rows.push(row); chans.push(chan); parts.push(row, chan);
    }
    cards.forEach((c, i) => c.classList.toggle("right", cols > 1 && colOf(i) >= cols / 2));
    box.classList.toggle("stacked", cols === 1);
    box.replaceChildren(...parts, wires);
    plan = { W, list, rowOf };
  };
  // draw measures where the rows came to stand and draws the lines.
  const draw = () => {
    const { W, list, rowOf } = plan, y0 = box.getBoundingClientRect().top;
    const edge = rows.map((r) => { const b = r.getBoundingClientRect(); return { top: b.top - y0, bottom: b.bottom - y0 }; }), gap = chans.map((c) => c.getBoundingClientRect().top - y0);
    const sig = W + ":" + edge.map((e) => e.top.toFixed(0) + "-" + e.bottom.toFixed(0)).join(",") + ":" + list.length;
    if (sig === drawn) return;
    drawn = sig;
    wires.setAttribute("width", W);
    wires.setAttribute("height", Math.ceil(box.scrollHeight));
    wires.setAttribute("viewBox", `0 0 ${W} ${Math.ceil(box.scrollHeight)}`);
    const tip = (x, y, up) => `${x.toFixed(1)},${y} ${(x - 4.5).toFixed(1)},${up ? y + 8 : y - 8} ${(x + 4.5).toFixed(1)},${up ? y + 8 : y - 8}`;
    wires.replaceChildren(...list.filter((l) => l.drawn).map((l) => {
      const ri = rowOf(l.i), rj = rowOf(l.j), same = ri === rj, xi = l.x[l.i + "b"], xj = l.x[l.j + (same ? "b" : "t")];
      const ly = gap[ri] + PAD + PILL / 2 + l.lane * LANE, yi = edge[ri].bottom, yj = same ? edge[rj].bottom : edge[rj].top;
      const way = l.far ? [[xi, yi], [xi, ly], [l.gx, ly], [l.gx, gap[rj - 1] + PAD + PILL / 2 + l.lane2 * LANE], [xj, gap[rj - 1] + PAD + PILL / 2 + l.lane2 * LANE], [xj, yj]] : [[xi, yi], [xi, ly], [xj, ly], [xj, yj]];
      const d = bent(way), { names, from, to, title } = l;
      const fresh = then && l.doors.some((a) => then.fresh.has(a.from + "/" + a.to)), up = l.doors.some((a) => alive(a.from) && alive(a.to));
      const g = svg("g", then ? { class: "conn" + (fresh ? " fresh" : ""), "data-ends": names.join(" ") }
        : { class: "conn" + (up ? " up" : ""), "data-ends": names.join(" "), tabindex: 0, role: "button",
          "aria-label": l.both ? `Devices in ${from} and ${to} can open things on each other: ${plural(l.doors.length, "connection")}. Show them.` : `Devices in ${from} can open things in ${to}: ${plural(l.doors.length, "connection")}. Show them.`,
          onclick: () => doorsBetween(title, l.doors), onkeydown: (ev) => { if (ev.key === "Enter") doorsBetween(title, l.doors); } },
      svg("title", {}, l.doors.slice(0, 12).map((a) => `${a.from} → ${a.to}: ${a.allow}`).join("\n") + (l.doors.length > 12 ? `\nand ${l.doors.length - 12} more` : "")),
      svg("path", { class: "hit", d }), svg("path", { class: "line", d }),
      (l.both || l.back) && svg("polygon", { class: "tip", points: tip(xi, yi, true) }), (l.both || !l.back) && svg("polygon", { class: "tip", points: tip(xj, yj, same) }),
      svg("g", { class: "pill", transform: `translate(${(l.px - l.pw / 2).toFixed(1)} ${(ly - PILL / 2).toFixed(1)})` },
        svg("rect", { class: "plate", width: l.pw, height: PILL, rx: 8 }), svg("rect", { class: "ico", x: 4, y: 4, width: 32, height: 18, rx: 5 }),
        svg("path", { class: "arrow", d: arrow(l.both) }),
        svg("text", { x: 44, y: 17 }, l.text)));
      g.addEventListener("mouseenter", () => light(new Set(names), g));
      g.addEventListener("mouseleave", () => light());
      if (!then) { g.addEventListener("focus", () => light(new Set(names), g)); g.addEventListener("blur", () => light()); }
      return g;
    }));
  };
  let width = 0;
  new ResizeObserver(() => {
    const W = Math.floor(box.clientWidth);
    if (!W) return;
    if (W !== width) { width = W; arrange(W); }
    draw();
  }).observe(box);

  if (then) return h("figure", { className: "mapbox" }, box);
  return h("figure", { className: "mapbox" }, box, h("figcaption", {},
    h("span", { className: "quiet" }, "A card is a group. A line joins two groups where a device of one may open something on a device of the other; the arrow points at what is opened. Point at a device to see who it is. Click a line for its connections and the rule behind each.")));
}

function attention() {
  const list = [], put = (look, text, label, go) => list.push(h("li", { className: look }, h("span", {}, text), label && (typeof go === "string" ? h("a", { href: go, className: "go" }, label) : h("button", { className: "link go", onclick: go }, label))));
  const names = (key) => state.devices.filter((d) => d[key]).map((d) => d.name).join(", ");
  // Without a server nobody knows more than what was signed.
  if (state.away) put("bad", state.away.other ? "Another server is where this network's server was." : `${lack(" of this network")}, so nothing can be changed.`, "See what to do", "#servers");
  if (names("forked")) put("bad", `The server gave a different history to ${names("forked")}.`, "See devices", "#devices");
  if (names("ahead")) put("bad", `${names("ahead")} has changes this page has not received.`, "See devices", "#devices");
  for (const s of state.away ? [] : state.servers.filter((s) => !s.working)) put("bad", `Server ${s.addr} cannot be reached by the active server.`, "See servers", "#servers");
  for (const c of state.checks.filter((c) => !c.ok)) put("bad", `A check in the rules no longer holds: ${c.why}.`, "See rules", "#rules");
  for (const d of unfit()) put("warn", `${d.name} opens nothing, because it does not meet a requirement. It must run ${d.unmet.join("; ")}.`, "See devices", "#devices");
  if (state.unsent?.lost) put("note", `A change was not made, because another came first: ${state.unsent.text}. Make it again if you still want it.`, "Clear this", (e) => run(e.currentTarget, "change-retry", { id: state.unsent.id }, (v) => v.said));
  else if (state.unsent) put("warn", `A change is signed and not confirmed: ${state.unsent.text}. No other change can be made here until it is settled.`, "Settle it", unsentDialog);
  if (state.restoring?.lost) put("warn", state.restoring.says, "It is off", (e) => run(e.currentTarget, "change-retry", { id: state.restoring.id, give_up: true }, (v) => v.said));
  else if (state.restoring) put("warn", `Bringing the network back on ${state.restoring.addr} is not finished. Nothing else can be changed here until it is settled.`, "Settle it", restoringDialog);
  if (state.away) return list;
  if (state.kit.file) put("warn", "The recovery kit is still on this computer, where it protects nothing.", "What to do", "#admins");
  else if (!state.kit.admin && state.me.role === "owner") put("note", "No recovery kit was made on this computer. If its key is lost, the network may be too.", "Make one", "#admins");
  const mine = state.proposals.filter((p) => p.can_sign);
  if (mine.length) put("warn", `${plural(mine.length, "change waits", "changes wait")} for your signature as the second admin.`, "Look", "#admins");
  if (state.devices.length && !state.rules) put("warn", "No rules exist, so no device can reach another.", "Write the first rule", () => writeRule());
  if (state.devices.length > 1 && state.rules && state.access && !state.access.length) put("warn", "The rules open nothing between the devices you have.", "Check the rules", "#rules");
  const gone = state.devices.filter((d) => d.expired), going = state.devices.filter((d) => !d.expired && d.expires && new Date(d.expires) - Date.now() < 7 * 86400e3);
  if (gone.length) put("warn", `${gone.map((d) => d.name).join(", ")} ${gone.length === 1 ? "has" : "have"} expired and can reach nothing until renewed.`, "See devices", "#devices");
  if (going.length) put("note", `${going.map((d) => d.name).join(", ")} ${going.length === 1 ? "expires" : "expire"} within a week.`, "See devices", "#devices");
  if (state.servers.length < 3) put("note", state.servers.length === 1 ? "There is one server. If it fails, devices stay connected but nothing can be changed." : "Two servers cannot take over from each other. A third makes any one of them safe to lose.", "See servers", "#servers");
  const never = state.devices.filter((d) => !d.online && !d.seen && !d.expired);
  if (never.length) put("note", `${never.map((d) => d.name).join(", ")} ${never.length === 1 ? "has" : "have"} not been seen since the server started.`, "See devices", "#devices");
  const soon = state.invites.filter((i) => new Date(i.expires) - Date.now() < 3600e3);
  if (soon.length) put("note", `${plural(soon.length, "invite expires", "invites expire")} within the hour.`, "See invites", "#invites");
  if (!state.sign_in) put("note", "People do not sign in when they add a device, so devices have no owner.", "Set it up", "#settings");
  return list;
}

function restoringDialog() {
  const { id, addr } = state.restoring;
  const giveUp = () => sure("Stay with the server you have?", "Give up the new one", "remove", (b) => run(b, "change-retry", { id, give_up: true }, (v) => v.said),
    h("p", {}, `Switch off the server at ${addr} first. If it has the network already, there would be two of it.`));
  ask("The network may be on a new server", h("p", {}, "This computer signed that ", h("strong", {}, addr), " is the network's server now, and does not know whether that server has it."),
    h("p", {}, "To finish, paste the same claim link again. If that server is lost as well, paste the one of another new server. Give it up only if the network has a server that works."),
    setup.windowNote("the claim link"), problem(), actions(h("button", { className: "main", onclick: (e) => setup.restoreCheck(e.target) }, "Finish it"), h("button", { className: "remove", onclick: giveUp }, "Give it up"), cancel("Not now")));
}

function unsentDialog() {
  const { id, text, at } = state.unsent;
  const giveUp = () => sure("Give this change up?", "Give up", "remove", (b) => run(b, "change-retry", { id, give_up: true }, (v) => v.said),
    h("p", {}, text + "."), h("p", {}, "A server that has it can still add it. One that is dishonest could keep it and show some devices a different history; devices warn when they notice."));
  ask("A change is not confirmed", h("p", {}, h("strong", {}, text + ".")),
    h("p", {}, "You signed it ", ago(at), ", and no server confirmed it. It may still be made, so this computer signs nothing else in its place: a dishonest server that holds two changes for one place could show devices two different histories."),
    problem(), actions(h("button", { className: "main", onclick: (e) => run(e.currentTarget, "change-retry", { id }, (v) => v.said) }, "Send it again"), h("button", { className: "remove", onclick: giveUp }, "Give it up"), cancel("Not now")));
}

function timeline(list) {
  return h("ol", { className: "timeline" }, list.map((e) => h("li", { className: e.kind }, h("span", { className: "what" }, e.text), h("span", { className: "quiet" }, ago(e.time), ", signed by ", e.by))));
}

// The first steps, for someone who has never seen this before.
function start() {
  const key = "started:" + state.id;
  if (state.away || localStorage.getItem(key)) return null;
  const list = [
    ["Create the network", true, "Done. This computer holds the key that signs every change."],
    ["Add your first device", state.devices.length >= 1, "A laptop, a phone or a server that should be on the network.", "Add a device", addDevice],
    ["Add a second one", state.devices.length >= 2, "A network needs two ends.", "Add a device", addDevice],
    ["Let them reach each other", state.rules > 0, "Nothing is allowed until a rule says so. You choose who may open what.", "Write the first rule", () => writeRule()],
    ["See that it works", !!state.access?.length, "The map below draws a line for every allowed connection.", "Test a connection", () => { accessMode = "test"; location.hash = "access"; render(true); }],
  ];
  const done = list.filter((s) => s[1]).length, at = list.findIndex((s) => !s[1]);
  if (at < 0) return null;
  return h("section", { className: "card start" }, h("div", { className: "cardhead" }, h("h2", {}, "Get started"),
    h("span", { className: "quiet" }, `${done} of ${list.length} done`), h("progress", { max: list.length, value: done, "aria-label": "Steps done" }),
    h("button", { className: "small", onclick: () => { localStorage.setItem(key, "1"); render(true); } }, "Hide")),
  h("ol", { className: "checklist" }, list.map(([title, ok, text, label, act], i) => h("li", { className: ok ? "done" : i === at ? "now" : "" },
    h("span", { className: "mark" }, ok ? icon("check") : String(i + 1)), h("div", {}, h("strong", {}, title), h("p", {}, text)), i === at && label && h("button", { className: "main", onclick: act }, label)))));
}

function overviewView() {
  const online = state.devices.filter((d) => d.online).length, todo = attention();
  const down = state.servers.filter((s) => !s.working).length;
  // One slim strip of what matters. What a number is made of is in its tooltip.
  const stat = (ic, look, n, text, sub, href) => h("a", { href, className: "stat " + look, title: sub }, icon(ic), h("strong", {}, String(n)), h("span", {}, text));
  const offline = state.devices.length - online;
  return [head(state.network, `Your private network. Devices on it reach each other from anywhere, and only where a rule allows it.`),
    start(),
    h("div", { className: "strip" },
      state.away ? stat("devices", "", state.devices.length, state.devices.length === 1 ? "device" : "devices", "Who is online is not known now", "#devices") : stat("devices", online ? "ok" : "", `${online}/${state.devices.length}`, state.devices.length === 1 ? "device online" : "devices online", offline ? `${offline} offline` : state.devices.length ? "All of them" : "None added yet", "#devices"),
      stat("access", "", state.access ? state.access.length : "–", state.access?.length === 1 ? "connection" : "connections", `Allowed by ${plural(state.rules, "rule")}`, "#access"),
      state.away ? stat("bell", "", "–", "pending approval", "Who waits is not known now", "#devices") : stat("bell", state.waiting.length ? "wait" : "", state.waiting.length, "pending approval", state.waiting.length ? "Waiting for you" : "None waiting", "#devices"),
      state.away ? stat("servers", "bad", few() ? `${state.away.waiting.length}/${state.servers.length}` : "None", few() ? "servers answering" : state.away.waiting ? "ready" : "answering", few() ? "More than half have to run" : lack(), "#servers") : stat("servers", down ? "bad" : "ok", down ? `${down} down` : "OK", "servers", `${state.servers.length - down} of ${state.servers.length} answering`, "#servers"),
      stat("activity", "", state.entries, state.entries === 1 ? "signed change" : "signed changes", "Every change, signed and kept", "#activity")),
    cols(
      panel("Access", h("a", { href: "#access", className: "small button" }, "Open the map"),
        !state.devices.length ? empty("devices", "No devices yet", "Add one and it appears here.", add("Add a device", addDevice))
          : state.access ? [map(), unasked()] : h("p", { className: "quiet" }, "This network is too large to draw. Look up one device under Access.")),
      [card(todo.length ? "Needs attention" : "Nothing needs attention",
        todo.length ? h("ul", { className: "todo" }, todo) : h("p", { className: "quiet" }, "Every server answers, every device has the same history, and no device is waiting for approval.")),
      panel("Latest changes", h("a", { href: "#activity", className: "small button" }, "All activity"), timeline(events.list.slice(0, 6)))])];
}

let accessMode = "map";
let picked; // the device whose access is listed, in a large network
const accessList = h("div"), tested = h("div", { className: "answer" });
const deviceOptions = () => state.devices.map((d) => [d.name, d.name]);
const targetOptions = () => [...deviceOptions(), ...state.routes.map((r) => [r.name, r.exit ? `${r.name} (the internet)` : `${r.name} (${r.prefix})`])];
// Rewind shows the network right after any of its changes. It is replayed from
// the signed log on this computer, so it is what every device was told, and
// not what a server remembers.
const past = { seq: -1, asked: 0, seen: new Map(), ever: [], where: new Map(), timer: 0, stage: h("div", { className: "stage" }) };
const pastOf = async (seq) => { if (!past.seen.has(seq)) past.seen.set(seq, await api("rewind", { seq })); return past.seen.get(seq); };
function rewindBox() {
  const last = state.entries - 1;
  if (past.seq < 0 || past.seq > last) past.seq = last;
  const slide = h("input", { type: "range", min: 0, max: last, step: 1, value: past.seq, "aria-label": "Which change to look at", oninput: () => go(Number(slide.value)) });
  const stop = () => { clearInterval(past.timer); past.timer = 0; play.replaceChildren(icon("play"), "Play"); };
  const play = h("button", { type: "button", onclick: () => {
    if (past.timer) return stop();
    if (past.seq >= last) go(0);
    play.replaceChildren(icon("pause"), "Pause");
    past.timer = setInterval(() => { if (past.seq >= last || !document.contains(slide)) return stop(); go(past.seq + 1); }, 1200);
  } }, icon("play"), "Play");
  const step = (by, label) => h("button", { type: "button", className: "small", "aria-label": label, onclick: () => { stop(); go(Math.max(0, Math.min(last, past.seq + by))); } }, by < 0 ? "Earlier" : "Later");
  async function go(seq) {
    past.seq = seq;
    slide.value = seq;
    const n = ++past.asked;
    try {
      const [now, before] = await Promise.all([pastOf(seq), seq > 0 ? pastOf(seq - 1) : null]);
      for (const d of now.devices) { if (!past.ever.includes(d.name)) past.ever.push(d.name); past.where.set(d.name, zoneName(d)); }
      if (n !== past.asked) return;
      if (!now.access) return past.stage.replaceChildren(h("p", { className: "quiet" }, "The network was too large to draw at that point."));
      const had = new Set((before?.access ?? []).map((a) => a.from + "/" + a.to + "=" + a.allow)), were = new Set((before?.devices ?? []).map((d) => d.name));
      const fresh = new Set(now.access.filter((a) => !had.has(a.from + "/" + a.to + "=" + a.allow)).map((a) => a.from + "/" + a.to));
      const born = new Set(now.devices.filter((d) => !were.has(d.name)).map((d) => d.name));
      const shut = (before?.access ?? []).filter((a) => !now.access.some((b) => b.from === a.from && b.to === a.to));
      // What differs from today, door by door.
      const today = new Map(state.access.map((a) => [a.from + "/" + a.to, a.allow])), thenOpen = new Map(now.access.map((a) => [a.from + "/" + a.to, a.allow]));
      const diff = [...new Set([...today.keys(), ...thenOpen.keys()])].filter((k) => today.get(k) !== thenOpen.get(k)).sort();
      past.stage.replaceChildren(
        h("p", { className: "moment" }, h("span", { className: "n" }, `${seq + 1} of ${last + 1}`), h("strong", {}, now.text), h("small", {}, when(now.time), ", signed by ", now.by)),
        map(now, { fresh, born, ever: past.ever, where: past.where }),
        h("p", { className: "quiet" }, seq === last ? "This is the network as it is now." : `${plural(now.devices.length, "device")}, ${plural(now.rules, "rule")} and ${plural(now.access.length, "allowed connection")} right after this change.`,
          fresh.size > 0 && ` It allowed ${plural(fresh.size, "connection")}, drawn in blue.`, shut.length > 0 && ` It blocked ${plural(shut.length, "connection")}: ${shut.slice(0, 4).map((a) => `${a.from} to ${a.to}`).join(", ")}${shut.length > 4 ? " and more" : ""}.`),
        seq !== last && diff.length > 0 && h("details", { className: "since" }, h("summary", {}, `${plural(diff.length, "connection is", "connections are")} different today`),
          table(["From", "To", "Then", "Today"], diff.slice(0, 60).map((k) => { const [from, to] = k.split("/"); return [from, to, thenOpen.get(k) ?? "blocked", today.get(k) ?? "blocked"]; }))));
    } catch (e) {
      if (n === past.asked) past.stage.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message));
    }
  }
  go(past.seq);
  return h("div", { className: "rewind" }, h("div", { className: "scrub" }, play, step(-1, "The change before"), slide, step(1, "The change after"),
    h("button", { type: "button", className: "small", onclick: () => { stop(); go(last); } }, "Now")), past.stage);
}

function accessView() {
  const intro = head("Access", "Every connection your rules allow right now. Anything that is not here is blocked.");
  if (!state.devices.length) return [intro, empty("access", "No devices yet", "Allowed connections appear here once devices have joined.", add("Add a device", addDevice))];
  const tab = (mode, text) => h("button", { type: "button", role: "tab", "aria-selected": String(accessMode === mode), onclick: () => { accessMode = mode; render(true); } }, text);
  const tabs = h("div", { className: "tabs", role: "tablist" }, state.access && tab("map", "Map"), state.access && tab("grid", "Table"), !state.access && tab("map", "One device"), tab("test", "Test a connection"), state.access && tab("past", "Rewind"));
  if (accessMode === "past" && state.access) {
    return [intro, tabs, cols(card(null, lede("Every change to this network was signed and is kept. Drag the handle, or press Play, to see who could open what after each one."), rewindBox()),
      help("What the past can tell", "A connection that was allowed for a week and is blocked today shows here. So does the day a device arrived, and who signed it in.",
        "It is replayed on this computer from the signed changes, so no server can tidy it up.", "Whether a device was switched on that day is not in the record, and neither is what it said it ran, so requirements are left out."))];
  }
  const none = !state.rules && h("p", { className: "banner warn" }, "There are no rules yet, so every connection is blocked. ", h("button", { className: "link", onclick: () => writeRule() }, "Write the first rule"));
  const about = help("How to read this", "Each device checks the rules itself. A server cannot allow a connection, and neither can a stolen password, because there are none.",
    "Click a line or a cell to see which rule opens it.", h("button", { onclick: () => writeRule() }, "Add a rule"));
  if (accessMode === "test") {
    const test = async (v, b) => {
      b.disabled = true;
      try {
        const service = v.service === "custom" ? v.custom.trim().toLowerCase() : v.service;
        const r = await api("explain", { from: v.from, to: v.to, service });
        const what = service ? whatText(service).toLowerCase() : "anything";
        tested.replaceChildren(h("p", { className: r.allowed ? "verdict yes" : "verdict no" }, r.allowed ? `Yes. ${v.from} can open ${what} on ${v.to}.` : `No. ${v.from} cannot open ${what} on ${v.to}.`),
          r.allowed && r.unsure ? doubtful(v.from) : "",
          ...(r.allowed ? [h("p", {}, "Because of:"), why(r)] : [h("p", {}, r.allow ? `It can open ${r.allow} there.` : "No rule connects them in this direction."), h("button", { onclick: () => writeRule({ from: v.from, to: v.to }) }, "Write a rule that allows it")]));
      } catch (e) { tested.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message)); } finally { b.disabled = false; }
    };
    const custom = field("Which service", "custom", { placeholder: "tcp/8080" }, "A protocol and a port, such as tcp/8080.");
    custom.hidden = true;
    return [intro, tabs, cols(card("Can this device open that one?", lede("Ask before you try it for real. The answer comes from the same rules the devices enforce."),
      form("test", test, h("div", { className: "row" }, choose("From", "from", deviceOptions()), choose("To", "to", targetOptions(), state.devices[1]?.name),
        choose("What", "service", [["", "Anything at all"], ...SERVICES.slice(1), ["custom", "Something else"]], "", null, { onchange: (e) => { custom.hidden = e.target.value !== "custom"; } }), custom),
      actions(h("button", { className: "main" }, "Test"))), tested), about)];
  }
  if (!state.access) {
    const show = async (v) => {
      picked = v.device;
      try {
        const list = await api("access", { device: picked });
        if (picked === v.device) accessList.replaceChildren(list.length ? table(["From", "To", "Can open", ""], list.map((a) => [a.from, a.to, a.allow, h("button", { className: "small", onclick: () => explain(a.from, a.to) }, "Why?")])) : h("p", {}, "Nothing is open to or from this device."), unasked() || "");
      } catch (e) { accessList.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message)); }
    };
    if (picked) show({ device: picked });
    return [intro, tabs, none, card(null, form("access", show, h("div", { className: "row" }, choose("Device", "device", deviceOptions(), picked), h("button", { className: "main" }, "Show access"))), accessList)];
  }
  if (accessMode === "map") return [intro, tabs, none, cols(card(null, map(), unasked()), about)];
  const to = [...state.devices.map((d) => ({ name: d.name })), ...state.routes.map((r) => ({ name: r.name, via: r.via, through: routers(r) }))];
  const open = new Map(state.access.map((a) => [a.from + "/" + a.to, a.allow]));
  return [intro, tabs, none, card(null, lede("Each row is a device, and each column is somewhere it might want to go. A filled cell is an allowed connection."), unasked(), h("div", { className: "scroll" }, h("table", { className: "doors" },
    h("thead", {}, h("tr", {}, h("td", { className: "self" }), to.map((t) => h("th", { scope: "col", className: t.via ? "net" : "" }, t.name)))),
    h("tbody", {}, state.devices.map((d) => h("tr", {}, h("th", { scope: "row" }, d.name), to.map((t) => {
      const allow = open.get(d.name + "/" + t.name);
      if (allow) return h("td", {}, h("button", { title: allow, "aria-label": `${d.name} can open ${allow} on ${t.name}. Show why.`, onclick: () => explain(d.name, t.name) }, h("span", {}, allow === "any" ? "everything" : allow)));
      const self = d.name === t.name || t.through?.includes(d.name);
      return h("td", { className: self ? "self" : "shut", title: self ? "" : `${d.name} cannot open anything on ${t.name}` });
    })))))))];
}

let query = "", only = "all", sortBy = "name", sortUp = true;
const deviceList = h("div");
// versions compares 1.10 and 1.9 as numbers.
function versions(a, b) {
  const x = (a ?? "").split("-")[0].split(".").map(Number), y = (b ?? "").split("-")[0].split(".").map(Number);
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) - (y[i] || 0);
  return 0;
}
// Each column's order. What a device has not said comes last.
const SORTS = {
  name: (a, b) => a.name.localeCompare(b.name),
  ip: (a, b) => versions(a.ip, b.ip),
  system: (a, b) => (a.system ?? "~").localeCompare(b.system ?? "~") || versions(a.release, b.release),
  knock: (a, b) => (a.knock ? 0 : 1) - (b.knock ? 0 : 1) || versions(a.knock, b.knock),
  state: (a, b) => (b.online ? 1 : 0) - (a.online ? 1 : 0) || new Date(b.seen ?? 0) - new Date(a.seen ?? 0),
  expires: (a, b) => new Date(a.expires ?? 8e15) - new Date(b.expires ?? 8e15),
};
function drawDevices() {
  const q = query.trim().toLowerCase();
  const by = (key, text) => h("button", { type: "button", className: "sort", "aria-pressed": String(sortBy === key), title: `Sort by ${text.toLowerCase()}`, onclick: () => { sortUp = sortBy === key ? !sortUp : true; sortBy = key; drawDevices(); } }, text, sortBy === key && h("span", { "aria-hidden": "true" }, sortUp ? " ↑" : " ↓"));
  const list = state.devices.filter((d) => (only === "all" || state.away || (only === "online") === d.online) && (!q || [d.name, d.ip, d.owner ?? "", d.guest ? "guest" : "", ...(d.groups ?? []).map((g) => "@" + g)].some((t) => t.toLowerCase().includes(q))))
    .sort((a, b) => (SORTS[sortBy](a, b) || a.name.localeCompare(b.name)) * (sortUp ? 1 : -1));
  deviceList.replaceChildren(list.length ? table([by("name", "Device"), by("ip", "Address"), "Groups", by("system", "System"), by("knock", "knock"), by("state", "State"), by("expires", "Expires"), ""], list.map((d) => [
    h("button", { className: "name", "data-name": d.name, onclick: () => deviceDrawer(d.name), "aria-label": `${d.name}, show details` }, h("span", { className: "avatar " + status(d).look }, icon(d.guest ? "guest" : pictureOf(d))), h("span", {}, h("strong", {}, d.name), h("small", {}, d.guest ? "may open " + d.guest : d.owner ?? "no owner"))),
    h("span", { className: "num" }, d.ip), d.guest ? h("span", { className: "chip guest" }, "guest") : h("span", { className: "stack" }, chips(d.groups), d.relay && h("a", { className: "chip role", href: "#networks", title: "Devices that cannot reach each other directly may send through it" }, "relay")),
    runs(d) || unsaid(), d.knock ? h("span", { className: "num" }, d.knock) : unsaid(),
    h("span", { className: "stack" }, dot(d), d.unmet?.length > 0 && h("small", { className: "warnText" }, "Opens nothing: a requirement is not met")), d.expires ? until(d.expires) : h("span", { className: "quiet" }, "never"), [
      d.expired && h("button", { className: "small", onclick: () => expiryDialog(d) }, "Renew"), h("button", { className: "small", onclick: () => deviceDrawer(d.name) }, "Details"), h("button", { className: "small remove", "aria-label": `Remove ${d.name}`, title: "Remove", onclick: () => removeDialog(d) }, icon("trash"))]]), "rows")
    : h("p", { className: "quiet pad" }, `No device matches. There are ${state.devices.length} in all.`));
}
function devicesView() {
  const about = help("What is a device?", "Anything that runs knock: a laptop, a phone, a server. Each has a name and a private address that work from anywhere.",
    "Whether one is online comes from messages it signed itself. A server can hide them but cannot invent them.",
    "Things that cannot run knock, such as a printer, are reached through a device near them. See Networks.");
  if (!state.devices.length) return [head("Devices", "The laptops, phones and servers on your network."), cols(empty("devices", "No devices yet", "Add the first one. It takes about a minute.", add("Add a device", addDevice)), about)];
  const online = state.devices.filter((d) => d.online).length;
  const pick = (value, text) => h("button", { type: "button", "aria-pressed": String(only === value), onclick: () => { only = value; render(true); } }, text);
  drawDevices();
  return [head(["Devices", h("span", { className: "n" }, String(state.devices.length))], "The laptops, phones and servers on your network.", add("Add a device", addDevice)),
    h("section", { className: "card flush" }, h("div", { className: "tools" },
      h("input", { type: "search", value: query, placeholder: "Search by name, address, owner or @group", "aria-label": "Filter devices", oninput: (e) => { query = e.target.value; drawDevices(); } }),
      h("div", { className: "pick", role: "group", "aria-label": "Show" }, pick("all", `All ${state.devices.length}`), !state.away && [pick("online", `Online ${online}`), pick("offline", `Offline ${state.devices.length - online}`)])),
    deviceList), about];
}

// The drawer shows everything known about one device.
async function deviceDrawer(name) {
  const d = state.devices.find((x) => x.name === name);
  if (!d) return;
  let list = state.access?.filter((a) => a.from === name || a.to === name);
  if (!list) try { list = await api("access", { device: name }); } catch { list = []; }
  const out = list.filter((a) => a.from === name), into = list.filter((a) => a.to === name);
  const doors = (rows, other) => rows.length ? h("ul", { className: "doorlist" }, rows.map((a) => h("li", {}, h("button", { className: "link", onclick: () => explain(a.from, a.to) }, a[other]), h("span", {}, a.allow === "any" ? "everything" : a.allow)))) : h("p", { className: "quiet" }, "Nothing.");
  const row = (k, v) => [h("dt", {}, k), h("dd", {}, v)];
  const past = events.list.filter((e) => e.about === name);
  const hush = state.away ? "Not known now" : "It has not said";
  const routes = state.routes.filter((r) => routers(r).includes(name));
  const dlg = ask(d.name, h("p", {}, dot(d)),
    d.unmet?.length > 0 && h("p", { className: "banner warn" }, `It opens nothing until it meets what the rules require. It must run ${d.unmet.join("; ")}. What may be opened on it stays as it is.`),
    d.guest && h("p", { className: "banner note" }, `A guest from outside. It may open ${d.guest}, and nothing else. No rule applies to it, and nothing here can open anything on it.`),
    d.guest ? actions(h("button", { onclick: () => expiryDialog(d) }, d.expired ? "Renew" : "Change when it leaves"), h("button", { className: "remove", onclick: () => removeDialog(d) }, "Remove"))
      : actions(h("button", { className: "main", onclick: () => { $("dialog").close(); writeRule({ from: d.name }); } }, "Write a rule for it"), h("button", { onclick: () => groupsDialog(d) }, "Set groups"), h("button", { onclick: () => expiryDialog(d) }, d.expired ? "Renew" : "Set expiry"),
        h("button", { onclick: () => shareDialog(d) }, icon("share"), "Share"), h("button", { className: "remove", onclick: () => removeDialog(d) }, "Remove")),
    h("h3", {}, "Can open"), doors(out, "to"), h("h3", {}, "Can be opened by"), doors(into, "from"), unasked(),
    h("h3", {}, "Details"),
    h("dl", { className: "facts" }, row("Address", h("span", { className: "num" }, d.ip)), row("Name on the network", `${d.name}.${state.network}.internal`), row("Owner", d.owner ?? "Nobody signed in"), d.guest ? row("Guest", "May open " + d.guest) : row("Groups", chips(d.groups)), row("Added", when(d.added)), row("Expires", d.expires ? [when(d.expires), " (", until(d.expires), ")"] : "Never"),
      row("System", runs(d) ? [runs(d), d.system === "linux" && h("small", {}, "the version of its kernel")] : hush), row("knock", d.knock ? h("span", { className: "num" }, d.knock) : hush),
      row("Reachable at", d.endpoints.length ? h("span", { className: "num" }, d.endpoints.join(", ")) : state.away ? hush : "Not announced"),
      routes.length ? row("Leads to", routes.map((r) => `${r.name} (${r.prefix})`).join(", ")) : null,
      d.relay ? row("Relay", "Devices that cannot reach each other directly may send through it. It cannot read what it carries.") : null,
      row("WireGuard key", [h("code", { title: d.key }, short(d.key)), " ", copy(d.key)]), row("Identity key", [h("code", { title: d.id }, short(d.id)), " ", copy(d.id)])),
    past.length ? [h("h3", {}, "History"), timeline(past)] : null);
  dlg.className = "drawer";
}

// Sharing lets one device from outside use one device here.
function shareDialog(d) {
  const custom = field("Which service", "custom", { placeholder: "tcp/8080" }, "tcp/8080, udp/5000-5010 …");
  custom.hidden = true;
  ask(`Share ${d ? d.name : "a device"} with someone outside`, lede("They get a link for one device of theirs. It can open what you choose here on this one device, and nothing else on your network. Nothing on your network can open anything on it, and it leaves by itself."),
    form("share", async (v, b) => {
      const to = d ?? state.devices.find((x) => x.name === v.to), what = v.what === "custom" ? v.custom.trim() : v.what;
      if (!what) return custom.querySelector("input").focus();
      let made;
      await run(b, "share", { id: to.id, services: what.split(",").map((x) => x.trim()), until: v.until }, (x) => { made = x; });
      if (!made) return;
      next("Your link for the guest", lede(`It is shown only once and works once, until ${when(made.until)}. Send it by a private channel.`),
        h("code", { className: "secret" }, made.link), forPhone(made.link),
        steps([onDevice("they"),
          ["It leaves by itself", `On ${when(made.expires)}. You can remove it sooner, or let it stay longer, on the Devices page.`]]),
        h("p", { className: "quiet" }, "A guest does see the names and addresses of your devices, though it can reach only this one."),
        actions(h("button", { className: "main", onclick: async (e) => { await navigator.clipboard.writeText(made.link); e.target.textContent = "Copied"; } }, "Copy link"), cancel("Done")));
    },
    !d && choose("Which device", "to", state.devices.filter((x) => !x.guest).map((x) => [x.name, x.name])),
    h("div", { className: "row" }, choose("What they may open", "what", [...SERVICES.slice(1), ["any", "Everything on this device"], ["custom", "Something else"]], "tcp/22", null, { onchange: (e) => { custom.hidden = e.target.value !== "custom"; } }), custom,
      choose("For how long", "until", [["24h", "One day"], ["7d", "One week"], ["30d", "One month"], ["90d", "Three months"]], "7d")),
    problem(), actions(h("button", { className: "main" }, "Create link"), cancel())));
}
function groupsDialog(d) {
  ask(`Groups for ${d.name}`, lede("A group is a label. A rule for a group applies to every device that carries it."), form("groups", (v, b) => run(b, "groups", { id: d.id, groups: groups(v.groups) }, (c) => { showChanges(`${d.name} is in new groups`, c); return `Set groups for ${d.name}.`; }),
    field("Groups", "groups", { value: (d.groups ?? []).join(", "), list: "groupnames" }, "Separate with commas. Rules refer to them as @name."), h("datalist", { id: "groupnames" }, groupNames().map((g) => h("option", { value: g }))), problem(),
    actions(h("button", { className: "main" }, "Set groups"), cancel())));
}
function expiryDialog(d) {
  ask(d.expired ? `Renew ${d.name}` : `When ${d.name} expires`, lede("An expired device stays on the list but can reach nothing, and nothing can reach it, until you renew it."), form("expiry", (v, b) => run(b, "expiry", { id: d.id, when: v.when.trim() || "never" }, (c) => { showChanges(`${d.name} has a new expiry`, c); return `Set when ${d.name} expires.`; }),
    whenField("Expires", "when", "A time from now such as 90d or 12h, a last day such as 2027-01-10, or never."), whenList(), problem(),
    actions(h("button", { className: "main" }, d.expired ? "Renew" : "Set expiry"), cancel())));
}
function removeDialog(d) {
  const theirs = d.owner ? state.devices.filter((x) => x.owner === d.owner) : [];
  sure(`Remove ${d.name}?`, `Remove ${d.name}`, "remove", (b) => run(b, "revoke", { id: d.id }, (c) => { showChanges(`Removed ${d.name}`, c); return `Removed ${d.name}.`; }),
    h("p", {}, "Other devices stop talking to it as soon as they hear. It can come back only by being added again as a new device."),
    theirs.length > 1 && h("p", { className: "quiet" }, `${d.owner} signed in on ${plural(theirs.length, "device")}. `, h("button", { type: "button", className: "link", onclick: () => removePerson(d.owner) }, `Remove all ${theirs.length} instead`)));
}
// When someone leaves, everything they signed in with goes in one step.
function removePerson(owner) {
  const theirs = state.devices.filter((x) => x.owner === owner);
  sure(`Remove every device of ${owner}?`, `Remove ${plural(theirs.length, "device")}`, "remove", (b) => run(b, "revoke-person", { owner, ids: theirs.map((x) => x.id) }, (c) => { showChanges(`Removed the devices of ${owner}`, c); return `Removed ${plural(theirs.length, "device")} of ${owner}.`; }),
    h("p", {}, "These are the devices this person signed in with:"),
    h("ul", { className: "held" }, theirs.map((x) => h("li", {}, icon("devices"), h("span", {}, h("strong", {}, x.name), h("small", {}, `${x.ip}, ${status(x).text}`))))),
    h("p", {}, "Other devices stop talking to them as soon as they hear. If the person can still sign in where you check who people are, take them off there too, or they can ask to join again."));
}

function groupsView() {
  const all = new Map(), get = (g) => all.get(g) ?? all.set(g, { members: [], invites: 0, rules: 0 }).get(g);
  for (const d of state.devices) for (const g of d.groups ?? []) get(g).members.push(d.name);
  for (const i of state.invites) for (const g of i.groups ?? []) get(g).invites++;
  const lines = state.rules ? state.policy.split("\n").map((l) => l.split("#")[0]) : [];
  for (const l of lines) for (const g of new Set([...l.matchAll(/@([a-z0-9-]+)/g)].map((m) => m[1]))) get(g).rules++;
  const rows = [...all].sort(([a], [b]) => a.localeCompare(b));
  const loose = state.devices.filter((d) => !d.groups?.length && !d.guest); // a guest is under no rule
  return [head("Groups", "Labels for devices, so that one rule can cover many of them."),
    cols([rows.length ? h("section", { className: "card flush" }, table(["Group", "Devices", "Used by", "Invites that add to it", ""], rows.map(([g, v]) => [h("strong", {}, "@" + g),
      v.members.length ? h("span", { className: "chips" }, v.members.map((n) => h("button", { className: "chip", onclick: () => deviceDrawer(n) }, n))) : h("span", { className: "quiet" }, "no devices"),
      v.rules ? h("a", { href: "#rules" }, plural(v.rules, "rule")) : h("span", { className: "warnText" }, "no rule, so it opens nothing"), v.invites || "–",
      h("button", { className: "small", onclick: () => writeRule({ from: "@" + g }) }, "Write a rule")])))
      : empty("groups", "No groups yet", "Open a device and choose Set groups, or name groups when you send an invite. Then one rule can cover them all.", state.devices.length ? h("a", { href: "#devices", className: "button" }, "Go to devices") : add("Add a device", addDevice)),
    loose.length && rows.length ? h("p", { className: "quiet" }, `In no group: ${loose.map((d) => d.name).join(", ")}.`) : null],
    help("Why groups?", "Without groups you write one rule per device. With them you write: everything in @family may open the media server.",
      "A device added to @family later gets the same access at once, with no new rule.", "Only an admin can put a device in a group. A device cannot join one by itself."))];
}

function invitesView() {
  const left = (t) => { const hours = (new Date(t) - Date.now()) / 3600e3; return hours < 1 ? "in under an hour" : hours < 48 ? `in ${plural(Math.round(hours), "hour")}` : `in ${Math.round(hours / 24)} days`; };
  return [head("Invites", "Links that let a device add itself, without you approving each one.", add("Send an invite link", inviteDialog)),
    cols(state.invites.length ? h("section", { className: "card flush" }, table(["Invite", "Used", "Link works", "Devices join", "Devices expire", ""], state.invites.map((i) => [h("code", {}, i.id), h("span", { className: "meter" }, h("meter", { min: 0, max: i.uses, value: i.used, "aria-label": `${i.used} of ${i.uses} used` }), `${i.used} of ${i.uses}`), h("span", { title: when(i.expires) }, left(i.expires)), i.guest ? h("span", { className: "chip guest" }, "guest: " + i.guest) : chips(i.groups), i.devices_expire ? when(i.devices_expire) : h("span", { className: "quiet" }, "never"),
      h("button", { className: "small remove", onclick: () => sure(`Cancel invite ${i.id}?`, "Cancel invite", "remove", (b) => run(b, "revoke-invite", { id: i.id }, "Cancelled the invite."), h("p", {}, "Its link stops working. Devices that already used it stay on the network.")) }, "Cancel")])))
      : empty("invites", "No invite can be used right now", "Links are shown once, when they are made. Used and expired ones stay in Activity.", add("Send an invite link", inviteDialog)),
    help("When to use a link", "Use a link for someone else's device, or to set up many at once. Anyone who has the link can join, so it is a secret.",
      "What a link may do is fixed when it is made: how many devices, until when, and into which groups.", "If you have the device in front of you, adding it with a code is safer.", h("button", { onclick: joinHere }, "Add a device with a code")))];
}

// Networks, exits and DNS servers are each added in a dialog that says what
// has to happen next.
function addNetwork(v, button, confirmed = "") {
  const exit = v.prefix === "internet";
  return run(button, "route-add", { ...v, confirmed }, (r) => {
    if (r.confirm) {
      const named = r.confirm.rules.length + r.confirm.changes.length > 0;
      sure(named ? `Give access to ${v.name}?` : `Add ${v.name}?`, exit ? "Add exit" : "Add network", "main", (b) => addNetwork(v, b, r.confirm.id),
        notes(r.confirm.notes),
        named && [h("p", {}, "Existing rules already use this name and would apply at once:"), h("ol", {}, r.confirm.rules.map((t) => h("li", {}, h("code", {}, t)))), changes(r.confirm.changes)]);
      return "";
    }
    next(exit ? `${v.name} is an exit` : `Added ${v.name}`, lede("Two things are left. Until both are done, nobody can use it."),
      steps([[`On ${v.also ? `${v.via} and on ${v.also}` : v.via}, open knock and go to This computer`, exit ? "Tick that it carries other devices' internet traffic, and save. This is how that device agrees to it." : "Tick that it passes traffic on to a network behind it, and save. This is how that device agrees to it.", terminal(exit ? "sudo knk service install --exit-node" : "sudo knk service install --router")],
        ["Say who may use it", exit ? "A rule for it opens the internet only, not private networks." : "Like any device, it stays blocked until a rule allows it."],
        exit && ["On each device that should use it", "Under This computer, choose this exit and save. Its internet traffic then leaves through it.", terminal("sudo knk service install --use-exit " + v.name)]]),
      actions(h("button", { className: "main", onclick: () => { $("dialog").close(); writeRule({ to: v.name }); } }, "Write the rule"), cancel("Later")));
    return "";
  });
}
function networkDialog() {
  ask("Add a network behind a device", lede("For things that cannot run knock, such as a printer, a camera or a whole office network. A Linux device that sits next to them passes traffic on."),
    form("network", (v, b) => addNetwork(v, b),
      field("Name", "name", { required: true, placeholder: "printer" }, "Rules and people use this name. Lower case, no spaces."),
      field("Its address, or the network's", "prefix", { required: true, placeholder: "192.168.1.20" }, "One address such as 192.168.1.20, or a range such as 192.168.1.0/24."),
      choose("Through which device", "via", deviceOptions(), null, "The device that is on that network. It must run Linux."),
      state.devices.length > 1 && choose("If that one cannot be reached, through", "also", [["", "Nothing: one device is enough"], ...deviceOptions()], "", "A second device on the same network. Each device moves to it by itself, within seconds, and back when the first has returned."), problem(),
      actions(h("button", { className: "main" }, "Add network"), cancel())));
}
// What to know before a change, such as devices too old to read it.
const notes = (list) => (list ?? []).map((t) => h("p", { className: "banner warn" }, t));
const routers = (r) => [r.via, ...(r.also ?? [])];
// Which devices lead to a network, and in which order they are tried.
function routersDialog(r, confirmed = "", chosen = null) {
  const most = 4, places = ["First", "If that one cannot be reached", "Then", "Then"];
  const now = chosen ?? routers(r);
  const send = (devices, button, id) => run(button, "route-through", { name: r.name, devices, confirmed: id }, (res) => {
    if (res.confirm) {
      sure(`Change which devices lead to ${r.name}?`, "Change", "main", (b) => send(devices, b, res.confirm.id),
        h("p", {}, "Each device will try them in this order, and use the first that it can reach and that passes traffic on:"),
        h("ol", {}, res.confirm.through.map((n) => h("li", {}, n))), notes(res.confirm.notes),
        res.confirm.changes.length ? [h("p", {}, "This changes what the rules open:"), changes(res.confirm.changes)] : h("p", {}, "The rules stay as they are: whoever may use the network still may. A device that leads to it is on it, and reaches it without a rule."),
        devices.some((n) => !routers(r).includes(n)) && h("p", { className: "quiet" }, `A device that is new here must agree: on it, open knock, go to This computer and tick that it passes traffic on to a network behind it.`));
      return "";
    }
    return `${r.name} is now reached through ${devices.join(", then ")}.`;
  });
  ask(`Devices that lead to ${r.name}`, lede(`Several devices on the same network can each pass traffic on to ${r.prefix}. Every device that uses it picks the first one it can reach, and moves on by itself when that one stops answering.`),
    form("routers", (v, b) => {
      const devices = [...Array(most).keys()].map((i) => v["r" + i]).filter(Boolean);
      if (new Set(devices).size !== devices.length) { b.form.querySelector(".alarm").textContent = "Each device can be chosen once."; return; }
      return send(devices, b, "");
    },
      [...Array(Math.min(most, state.devices.length)).keys()].map((i) => choose(places[i], "r" + i, i ? [["", "Nobody"], ...deviceOptions()] : deviceOptions(), now[i] ?? "")),
      h("p", { className: "quiet" }, "What is open through one device is cut when traffic moves to another, and has to be opened again."), problem(),
      actions(h("button", { className: "main" }, "Review the change"), cancel())));
}
function exitDialog() {
  ask("Add an exit", lede("An exit lets other devices send their internet traffic through one device, for example from a café through the one at home. Websites then see the exit's address."),
    form("exit", (v, b) => addNetwork({ ...v, prefix: "internet" }, b),
      field("Name", "name", { required: true, placeholder: "home-internet" }, "Rules and people use this name. Lower case, no spaces."),
      choose("Which device is the exit", "via", deviceOptions(), null, "It must run Linux and stay switched on."), problem(),
      actions(h("button", { className: "main" }, "Add exit"), cancel())));
}
function dnsDialog() {
  const domain = field("Domain", "domain", { placeholder: "corp.example" }, "Names that end in this go to the servers below.");
  ask("Set DNS servers", lede("DNS turns names into addresses. Here you say which servers answer for which names. The list is signed, so no server can swap it."),
    form("dns", (v, b) => run(b, "dns-set", { domain: v.scope === "all" ? "." : v.domain, servers: v.servers }, (r) => { next("DNS servers set", lede(r.advice), actions(cancel("Done"))); return ""; }),
      choose("For which names", "scope", [["domain", "Names under one domain, on every device"], ["all", "Every other name, on devices that use an exit"]], "domain", "The second keeps the questions of a device that uses an exit away from the network it sits in.",
        { onchange: (e) => { domain.hidden = e.target.value === "all"; } }),
      domain, field("Server addresses", "servers", { required: true, placeholder: "10.0.0.53" }, "One to three addresses, separated by commas."), problem(),
      actions(h("button", { className: "main" }, "Set servers"), cancel())));
}
// A device that carries for two others, in place of a server. The page shows
// what the change means, as the dashboard worked it out, and confirms exactly that.
function relaySend(name, on, button, id) {
  return run(button, "relay-set", { device: name, on, confirmed: id }, (res) => {
    if (res.confirm) {
      sure(on ? `Make ${name} a relay?` : `Stop ${name} being a relay?`, on ? "Make it a relay" : "Stop it", on ? "main" : "remove", (b) => relaySend(name, on, b, res.confirm.id),
        res.confirm.means.map((t) => h("p", {}, t)), notes(res.confirm.notes));
      return "";
    }
    if (!on) return `${name} is no longer a relay.`;
    next(`${name} is a relay`, lede("One thing is left. Until it is done, it carries nothing."),
      steps([[`On ${name}, open knock and go to This computer`, "Tick that it carries for devices that cannot reach each other, and save. This is how that device agrees to it.", terminal("sudo knk service install --relay")]]),
      actions(cancel("Done")));
    return "";
  });
}
// A guest is from outside, and the phone apps only connect.
const relayable = () => state.devices.filter((d) => !d.relay && !d.guest && d.system !== "ios" && d.system !== "android");
function relayDialog() {
  const can = relayable().map((d) => [d.name, `${d.name}${d.online || state.away ? "" : " (offline)"}`]);
  ask("Add a relay", lede("Two devices behind strict routers sometimes cannot reach each other directly. They then send through a server. A relay is a device of yours that carries for them instead: often closer, and still there when no server can be reached."),
    form("relay", (v, b) => relaySend(v.device, true, b, ""),
      choose("Which device", "device", can, null, "One that stays switched on and that others can reach: with a public address, or a forwarded UDP port. A phone cannot be one."), problem(),
      actions(h("button", { className: "main" }, "Review the change"), cancel())));
}
function networksView() {
  const users = (name) => state.access ? state.access.filter((a) => a.to === name).length : null;
  const rows = (list, lost) => list.map((r) => [h("strong", {}, r.name), r.exit ? "The internet" : h("span", { className: "num" }, r.prefix),
    h("span", {}, routers(r).map((n, i) => [i ? h("span", { className: "quiet" }, ", then ") : null, h("button", { className: "link", onclick: () => deviceDrawer(n) }, n)]),
      !r.exit && state.devices.length > 1 && [" ", h("button", { className: "small", onclick: () => routersDialog(r) }, r.also?.length ? "Change" : "Add a second")]),
    users(r.name) === null ? "–" : users(r.name) ? plural(users(r.name), "device") : h("button", { className: "link warnText", onclick: () => writeRule({ to: r.name }) }, "nobody yet: write a rule"),
    h("button", { className: "small remove", onclick: () => sure(`Remove ${r.name}?`, `Remove ${r.name}`, "remove", (b) => run(b, "route-remove", { name: r.name }, (c) => { showChanges(`Removed ${r.name}`, c); return `Removed ${r.name}.`; }),
      h("p", {}, `${lost(r)} Rules that name it apply again if you add something with this name.`)) }, "Remove")]);
  const nets = state.routes.filter((r) => !r.exit), exits = state.routes.filter((r) => r.exit);
  const allNames = (d) => d.domain === ".";
  const need = !state.devices.length && h("p", { className: "quiet" }, "Add a device first.");
  const relays = state.devices.filter((d) => d.relay);
  return [head("Networks", "Reach things beyond your devices: a printer, an office, the internet through home, and names only your own servers know."),
    cols([
      panel("Networks behind a device", !need && add("Add a network", networkDialog), lede("For things that cannot run knock, such as a printer or an office network."),
        nets.length ? table(["Name", "Address", "Through", "Who may use it", ""], rows(nets, (r) => `Devices can no longer reach ${r.prefix} through ${routers(r).join(" or ")}.`)) : need || h("p", { className: "quiet" }, "None yet.")),
      panel("Exits", !need && add("Add an exit", exitDialog), lede("Send a device's internet traffic through another one, for example from a café through home."),
        exits.length ? table(["Name", "Reaches", "Leaves at", "Who may use it", ""], rows(exits, (r) => `Devices that use ${r.name} lose their internet connection until they are started without it.`)) : need || h("p", { className: "quiet" }, "None yet.")),
      panel("Relays", !need && relayable().length > 0 && add("Add a relay", relayDialog), lede("A device of yours that carries for two others when they cannot reach each other directly, in place of a server."),
        relays.length ? table(["Device", "State", "knock", ""], relays.map((d) => [h("button", { className: "link", onclick: () => deviceDrawer(d.name) }, h("strong", {}, d.name)), dot(d), d.knock ? h("span", { className: "num" }, d.knock) : unsaid(),
          h("button", { className: "small remove", onclick: (e) => relaySend(d.name, false, e.currentTarget, "") }, "Remove")])) : need || h("p", { className: "quiet" }, "None. Devices that cannot reach each other directly send through a server.")),
      panel("DNS servers", add("Set DNS servers", dnsDialog), lede("Which servers turn names into addresses, for example the names of an office."),
        state.dns.length ? table(["Names", "Servers", "Used by", ""], state.dns.map((d) => [h("strong", {}, allNames(d) ? "Every other name" : d.domain), h("span", { className: "num" }, d.servers.join(", ")), allNames(d) ? "Devices that use an exit" : "Every device",
          h("button", { className: "small remove", onclick: () => sure(`Remove the DNS servers for ${allNames(d) ? "every other name" : d.domain}?`, "Remove", "remove", (b) => run(b, "dns-remove", { domain: d.domain }, "Removed. Devices ask their usual DNS servers again."),
            h("p", {}, "Devices go back to the DNS servers their own network gives them for these names.")) }, "Remove")])) : h("p", { className: "quiet" }, "None. Devices use the servers their own network gives them."))],
    help("Three parties must agree", "You, by adding it here and writing a rule. The device that passes traffic on, by how it is started. And for an exit, each device that uses it.",
      "So neither an admin nor a server can quietly send a device's traffic somewhere else.", "An exit opens the internet only. Private networks always need an entry and a rule of their own.",
      "A relay is different: it opens nothing. What it carries stays encrypted between the two devices, and the rules decide who may talk as before."))];
}

// Rules can be written without knowing how they are spelled.
let draft; // unsaved rules survive switching sections
let preset = {}; // what the builder starts with
const previewed = h("div"), ruleList = h("div"), checkList = h("div"), needList = h("div");
const checkText = (c) => [h("strong", {}, whoText(c.from)), c.not ? " must never open " : " must always be able to open ", h("em", {}, c.what ? whatText(c.what).toLowerCase() : "anything"), " on ", h("strong", {}, whoText(c.to))];
function writeRule(start = {}) {
  preset = start;
  if (location.hash === "#rules") render(true); else location.hash = "rules";
  setTimeout(() => document.querySelector(".builder select")?.focus(), 50);
}
// What a device says it runs, and what a requirement asks for, in words.
const SYSTEMS = { macos: "macOS", linux: "Linux", windows: "Windows", ios: "iOS", android: "Android", freebsd: "FreeBSD" };
const runs = (d) => (d.system ? `${SYSTEMS[d.system] ?? d.system}${d.release ? " " + d.release.split("-")[0] : ""}` : "");
function needWords(what) {
  const least = (v) => (v ?? "").replace(/\+$/, "");
  return what.split(",").map((p) => p.trim().split(/\s+/)).map(([k, ...v]) => (k === "system" ? v.map((x) => SYSTEMS[x] ?? x).join(" or ")
    : k === "knock" ? `knock ${least(v[0])} or newer` : `${SYSTEMS[k] ?? k} ${least(v[0])} or newer if it is on ${SYSTEMS[k] ?? k}`)).join(", and ");
}
const unfit = () => state.devices.filter((d) => d.unmet?.length);
// unfitNote names the devices a preview says would open nothing.
const unfitNote = (v) => v.unfit?.length > 0 && [h("p", { className: "banner warn" }, `With these rules, ${v.unfit.map((u) => u.name).join(", ")} would open nothing, because of what ${v.unfit.length === 1 ? "it says it runs" : "they say they run"}.`),
  h("ul", { className: "held" }, v.unfit.map((u) => h("li", { className: "no" }, icon("bad"), h("span", {}, h("strong", {}, u.name), h("small", {}, "It must run " + u.unmet.join("; ") + ".")))))];
function readRules(text) {
  return text.split("\n").map((line, i) => {
    const [rule, ...note] = line.split("#");
    // A rule that is turned off is kept as its line, so that whatever draws
    // open doors passes it by, and it carries what it would open.
    const off = rule.trim().match(/^off\s+allow\s+(.+?)\s*->\s*(.+?)\s*:\s*(.+?)(?:\s+until\s+(\S+))?$/);
    if (off) return { i, raw: line, off: true, from: off[1], to: off[2], what: off[3], until: off[4], note: note.join("#").trim() };
    const m = rule.trim().match(/^allow\s+(.+?)\s*->\s*(.+?)\s*:\s*(.+?)(?:\s+until\s+(\S+))?$/);
    const c = rule.trim().match(/^check\s+(not\s+)?(.+?)\s*->\s*([^:]+?)\s*(?::\s*(.+))?$/);
    if (c) return { i, check: true, not: !!c[1], from: c[2], to: c[3], what: c[4], note: note.join("#").trim() };
    const q = rule.trim().match(/^require\s+([^:]+?)\s*:\s*(.+)$/);
    if (q) return { i, need: true, who: q[1], what: q[2], note: note.join("#").trim() };
    return m ? { i, from: m[1], to: m[2], what: m[3], until: m[4], note: note.join("#").trim() } : rule.trim() ? { i, raw: line } : null;
  }).filter(Boolean);
}
// Who or where a rule speaks of, as a row of labels. A device answers a
// pointer with its card, and a group says how many it holds.
const parties = (text) => h("span", { className: "chips" }, text.split(",").map((x) => x.trim()).filter(Boolean).map((x) => {
  if (x === "*") return h("span", { className: "chip party" }, icon("all"), "every device");
  if (x[0] === "@") { const in_ = state.devices.filter((d) => d.groups?.includes(x.slice(1))); return h("a", { className: "chip party", href: "#groups", title: in_.length ? in_.map((d) => d.name).join(", ") : "No device is in this group yet" }, icon("groups"), x.slice(1), h("span", { className: "count" }, String(in_.length))); }
  const d = state.devices.find((v) => v.name === x), r = state.routes.find((v) => v.name === x);
  if (d) return h("span", { className: "haswho" }, h("button", { className: "chip party", onclick: () => deviceDrawer(d.name) }, icon(pictureOf(d)), d.name), deviceCard(d));
  return h("span", { className: "chip party" + (r ? " net" : ""), title: r ? (r.exit ? "The internet, through " + r.via : `${r.prefix}, through ${routers(r).join(", then ")}`) : "Nothing has this name" }, icon(r ? (r.exit ? "exit" : "networks") : "info"), x);
}));
const arrow = (both) => svg("svg", { class: "dir", viewBox: "0 0 44 12", "aria-hidden": "true" }, svg("path", { d: both ? "M5 6H39M9 2L5 6l4 4M35 2l4 4-4 4" : "M4 6H40M36 2l4 4-4 4" }));

function rulesView() {
  const text = h("textarea", { value: draft ?? state.policy, spellcheck: false, "aria-label": "Rules as text", oninput: () => { draft = text.value; canvas.keep(); discard.hidden = false; previewed.replaceChildren(); drawRules(); } });
  const reset = () => { draft = undefined; canvas.keep(); previewed.replaceChildren(); shown.view = ""; };
  const discard = h("button", { hidden: draft === undefined, onclick: () => { reset(); render(true); } }, "Discard edits");
  if (draft === undefined) previewed.replaceChildren();
  const edit = (now) => { text.value = now; text.dispatchEvent(new Event("input")); };
  const drawRules = () => {
    const all = readRules(text.value), list = all.filter((r) => !r.check && !r.need), checks = all.filter((r) => r.check), needs = all.filter((r) => r.need);
    needList.replaceChildren(...[needs.length ? h("ol", { className: "rulelist" }, needs.map((n, i) => h("li", {},
      h("span", { className: "mark" }, icon("devices")),
      h("span", {}, h("strong", {}, n.who === "*" ? "Every device" : whoText(n.who)), " must run ", h("em", {}, needWords(n.what)), n.note && h("small", {}, n.note)),
      h("button", { className: "small remove", "aria-label": `Delete requirement ${i + 1}`, onclick: () => drop(n) }, "Delete"))))
      : h("p", { className: "quiet" }, "No requirements. One could say: every device must run a recent knock."),
    draft === undefined && unfit().length > 0 && h("ul", { className: "held" }, unfit().map((d) => h("li", { className: "no" }, icon("bad"), h("span", {}, h("strong", {}, d.name), " opens nothing now.", h("small", {}, "It must run " + d.unmet.join("; ") + ".")))))].filter(Boolean));
    const drop = (r) => edit(text.value.split("\n").filter((_, i) => i !== r.i).join("\n"));
    // The answers are for the rules in force, so they show only while nothing is edited.
    const holds = (n) => (draft === undefined ? state.checks[n] : null);
    checkList.replaceChildren(checks.length ? h("ol", { className: "rulelist" }, checks.map((c, n) => h("li", { className: holds(n) && !holds(n).ok ? "broken" : "" },
      h("span", { className: "mark " + (holds(n) ? (holds(n).ok ? "yes" : "no") : "") }, icon(holds(n) && !holds(n).ok ? "bad" : "admins")),
      h("span", {}, checkText(c), holds(n) && !holds(n).ok && h("small", { className: "alarm" }, `Broken: ${holds(n).why}.`), c.note && h("small", {}, c.note)),
      h("button", { className: "small remove", "aria-label": `Delete check ${n + 1}`, onclick: () => drop(c) }, "Delete"))))
      : h("p", { className: "quiet" }, "No checks. A check is a promise the rules must keep, such as: guests must never open anything on the servers."));
    // Turning a rule off keeps its line and shuts its door. Like every edit,
    // it is previewed and signed before it counts.
    const turn = (r) => edit(text.value.split("\n").map((line, i) => (i !== r.i ? line : r.off ? line.replace(/^(\s*)off\s+/, "$1") : line.replace(/^(\s*)/, "$1off "))).join("\n"));
    const lines = text.value.split("\n"), fresh = (r) => (moved.rules && !moved.rules.has(lines[r.i].trim()) ? " fresh" : "");
    // One row for a rule: who, which way, where, what, until when, and a switch.
    const both = (r) => !r.off && list.some((o) => !o.off && !o.raw && o.from === r.to && o.to === r.from);
    ruleList.replaceChildren(list.length ? h("div", { className: "policybox" }, h("table", { className: "policy" },
      h("thead", {}, h("tr", {}, ["Rule", "Who", "", "Where", "What", "On", ""].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, list.map((r, n) => (r.raw && !r.off ? h("tr", { className: fresh(r).trim() }, h("td", { className: "n" }, String(n + 1)), h("td", { colSpan: 5 }, h("code", {}, r.raw)),
        h("td", {}, h("button", { className: "small remove", "aria-label": `Delete rule ${n + 1}`, onclick: () => drop(r) }, "Delete")))
        : h("tr", { className: (r.off ? "off" : "") + fresh(r) },
          h("td", { className: "n", title: r.note || "" }, h("strong", {}, r.note || `Rule ${n + 1}`)),
          h("td", {}, parties(r.from)), h("td", { className: "way" + (both(r) ? " both" : ""), title: both(r) ? "Another rule opens the way back" : "One way only" }, arrow(both(r))), h("td", {}, parties(r.to)),
          h("td", { className: "what", title: r.what }, whatText(r.what), r.until && h("span", { className: "chip ends" }, "until " + r.until)),
          h("td", {}, h("button", { className: "switch", role: "switch", "aria-checked": String(!r.off), "aria-label": `Rule ${n + 1} is ${r.off ? "off" : "on"}. Turn it ${r.off ? "on" : "off"}.`, title: r.off ? "Turned off. Turn it on" : "On. Turn it off", onclick: () => turn(r) }, h("span", {}))),
          h("td", {}, h("button", { className: "small remove", "aria-label": `Delete rule ${n + 1}`, title: "Delete", onclick: () => drop(r) }, icon("trash")))))))))
      : h("p", { className: "quiet" }, "No rules, so every connection is blocked. Add one above."));
    moved.rules = new Set(lines.map((l) => l.trim()));
  };
  drawRules();
  const check = async (button) => {
    const checked = draft = text.value;
    canvas.keep();
    discard.hidden = false;
    button.disabled = true;
    try {
      const v = await api("policy-check", { text: checked });
      if (draft !== checked) return; // edited meanwhile
      const broken = v.checks.filter((c) => !c.ok);
      previewed.replaceChildren(card("What would change", v.notes.map((n) => h("p", { className: "banner warn" }, "Note: " + n)), changes(v.changes),
        v.checks.length > 0 && h("ul", { className: "held" }, v.checks.map((c) => h("li", { className: c.ok ? "yes" : "no" }, icon(c.ok ? "ok" : "bad"),
          h("span", {}, h("code", {}, c.text), h("small", {}, c.ok ? "Still holds." : `Would break: ${c.why}.`))))),
        unfitNote(v),
        broken.length > 0 && h("p", { className: "banner bad" }, `These rules cannot be applied, because they break ${broken.length === 1 ? "a check" : "checks"}. Change the rule, or delete the check if it no longer says what you want.`),
        actions(h("button", { className: "main", disabled: broken.length > 0, onclick: (e) => run(e.target, "policy-apply", { text: checked, id: v.id }, () => { reset(); return "Applied the rules. Devices enforce them as soon as they receive them."; }) }, "Apply these rules"))));
      previewed.scrollIntoView({ block: "nearest", behavior: "smooth" });
    } catch (e) {
      previewed.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message));
    } finally { button.disabled = false; }
  };
  const who = [["*", "Every device"], ...groupNames().map((g) => ["@" + g, `Group @${g}`]), ...deviceOptions()];
  const where = [...who, ...state.routes.map((r) => [r.name, r.exit ? `${r.name} (the internet)` : `${r.name} (network)`])];
  const custom = field("Which service", "custom", { placeholder: "tcp/8080" }, "tcp/8080, udp/5000-5010 …");
  custom.hidden = true;
  const start = preset;
  preset = {};
  const builder = form("builder", (v, b) => {
    const what = v.what === "custom" ? v.custom.trim() : v.what;
    if (!what) return custom.querySelector("input").focus();
    edit(text.value.replace(/\n*$/, text.value.trim() ? "\n" : "") + `allow ${v.from} -> ${v.to}: ${what}${v.until ? " until " + v.until : ""}\n`);
    check(b);
  },
  h("div", { className: "row" }, choose("Who", "from", who, start.from ?? state.devices[0]?.name), h("span", { className: "join" }, "can open"),
    choose("What", "what", [...SERVICES, ["custom", "Something else"]], start.what ?? "any", null, { onchange: (e) => { custom.hidden = e.target.value !== "custom"; } }), custom,
    h("span", { className: "join" }, "on"), choose("Where", "to", where, start.to ?? state.devices[1]?.name ?? "*"),
    field("Until (optional)", "until", { type: "date" }), h("button", { className: "main" }, icon("plus"), "Add rule")));
  builder.className = "builder";
  const checker = form("checker", (v, b) => {
    const what = v.must === "not" && v.what === "any" ? "" : ": " + v.what;
    edit(text.value.replace(/\n*$/, text.value.trim() ? "\n" : "") + `check ${v.must === "not" ? "not " : ""}${v.from} -> ${v.to}${what}\n`);
    check(b);
  },
  h("div", { className: "row" }, choose("Who", "from", who, groupNames()[0] ? "@" + groupNames()[0] : "*"),
    choose("Must", "must", [["not", "must never open"], ["", "must always be able to open"]], "not"),
    choose("What", "what", [["any", "Anything"], ...SERVICES.slice(1)], "any"),
    h("span", { className: "join" }, "on"), choose("Where", "to", where, state.devices[0]?.name ?? "*"), h("button", {}, icon("plus"), "Add check")));
  checker.className = "builder";
  const newest = state.devices.map((d) => d.knock).filter(Boolean).sort((a, b) => versions(b, a))[0];
  const needer = form("needer", (v, b) => {
    const least = (x) => x.trim().replace(/\+$/, "");
    const parts = [least(v.knock) && `knock ${least(v.knock)}+`, v.system && `system ${v.system}`, least(v.macos) && `macos ${least(v.macos)}+`, least(v.linux) && `linux ${least(v.linux)}+`].filter(Boolean);
    if (!parts.length) return needer.querySelector("input").focus();
    edit(text.value.replace(/\n*$/, text.value.trim() ? "\n" : "") + `require ${v.who}: ${parts.join(", ")}\n`);
    check(b);
  },
  lede("Fill in what matters and leave the rest empty."),
  h("div", { className: "row" }, choose("Who", "who", who, "*"), h("span", { className: "join" }, "must run"),
    field("knock, at least", "knock", { placeholder: newest ?? "0.2.0" }), choose("System", "system", [["", "Any system"], ["macos", "macOS"], ["linux", "Linux"], ["macos linux", "macOS or Linux"]], "")),
  h("div", { className: "row" }, field("macOS, at least", "macos", { placeholder: "14" }), field("Linux kernel, at least", "linux", { placeholder: "6.1" }), h("button", {}, icon("plus"), "Add requirement")));
  needer.className = "builder";
  const useTemplate = (t) => sure(`Start from “${t.name}”?`, "Use this template", "main", (b) => { $("dialog").close(); edit(t.text); check(b); },
    lede(t.about), h("p", {}, "It replaces the rules shown now, and nothing changes until you have previewed and applied it. Its groups are ", h("strong", {}, t.groups.map((g) => "@" + g).join(", ")), ": afterwards, put each device in the one that fits, on the Devices page."));
  const templates = h("div", { className: "choices" }, state.templates.map((t) => h("button", { type: "button", className: "choice", onclick: () => useTemplate(t) }, icon("template"), h("strong", {}, t.name), h("span", {}, t.about))));
  const fresh = !state.rules && !readRules(text.value).length;
  return [head("Rules", "Rules decide who may open what. Anything no rule allows is refused, so an empty list means nothing is open."),
    fresh && panel("Start from a template", null, lede("Rules for a common setup, with checks that keep them true. You can change every line afterwards."), templates),
    cols([panel("Your rules", actions(h("button", { className: "main", onclick: (e) => check(e.target) }, "Preview changes"), discard), ruleList),
      panel(["Checks", h("span", { className: "n" }, String(readRules(text.value).filter((r) => r.check).length))], null,
        lede("A check is a promise the rules must keep. No change that breaks one can be signed: not new rules, not a group, not a shared device."), checkList,
        h("details", {}, h("summary", {}, "Add a check"), checker)),
      panel(["Requirements", h("span", { className: "n" }, String(readRules(text.value).filter((r) => r.need).length))], null,
        lede("What a device must run to open anything at all. One that does not keeps its place and opens nothing until it does. A device says these things about itself, so this stops an outdated or forgotten device, not one that lies."), needList,
        h("details", {}, h("summary", {}, "Add a requirement"), needer)),
      !fresh && h("section", { className: "card" }, h("details", {}, h("summary", {}, "Start again from a template"), templates)), previewed],
      [Object.assign(panel("Add a rule", null, lede("Read it as a sentence. Nothing changes until you have seen who gains and loses what."), builder), { className: "card addrule" }),
        h("section", { className: "card" }, h("details", { open: draft !== undefined && !readRules(draft).length }, h("summary", {}, "Edit as text"),
        lede("The same rules, one per line. Edit here if you prefer typing."), text,
        h("dl", { className: "facts" }, h("dt", {}, "Form"), h("dd", {}, h("code", {}, "allow who -> where: what")), h("dt", {}, "who, where"), h("dd", {}, "a device, @group, a network or exit, or * for every device"), h("dt", {}, "what"), h("dd", {}, "tcp/22, udp/8000-8999, icmp, or any"), h("dt", {}, "until"), h("dd", {}, "optional last day, such as until 2027-01-10"), h("dt", {}, "# text"), h("dd", {}, "a note, kept with the rule"), h("dt", {}, "off"), h("dd", {}, h("code", {}, "off allow who -> where: what"), " keeps a rule and turns it off"),
          h("dt", {}, "check"), h("dd", {}, h("code", {}, "check not who -> where"), " must stay impossible; ", h("code", {}, "check who -> where: what"), " must stay possible"),
          h("dt", {}, "require"), h("dd", {}, h("code", {}, "require who: knock 0.4+, system macos linux, macos 14+"), " is what those devices must run to open anything")))),
      help("How rules work", "A rule allows a connection in one direction. If the laptop may open the server, the server still cannot open the laptop.",
        "Every device checks the rules itself, so a server cannot allow a connection.", "Use a group instead of a device and the rule covers everything in it, now and later.")])];
}

let kind = "all", sought = "";
const eventList = h("div");
const kinds = { all: "Everything", devices: "Devices", access: "Rules and groups", invites: "Invites", networks: "Networks", admins: "Admins and second signatures", setup: "Servers and sign-in" };
const kindOf = { device: "devices", revoke_device: "devices", set_expiry: "devices", set_dns: "networks", remove_dns: "networks", set_admin: "admins", remove_admin: "admins", two_person: "admins", propose: "admins", approve: "admins", reject: "admins", set_groups: "access", policy: "access", invite: "invites", revoke_invite: "invites", set_route: "networks", remove_route: "networks", set_relay: "networks", genesis: "setup", servers: "setup", sign_in: "setup" };
function drawEvents() {
  const q = sought.trim().toLowerCase();
  const list = events.list.filter((e) => (kind === "all" || kindOf[e.kind] === kind) && (!q || (e.text + " " + e.by).toLowerCase().includes(q)));
  eventList.replaceChildren(list.length ? table(["When", "What changed", "Signed by", "Entry"], list.slice(0, 500).map((e) => [h("span", { className: "nowrap" }, when(e.time)), e.text, e.by, h("code", { title: `Hash ${e.hash}` }, `#${e.seq} ${e.hash.slice(0, 8)}`)]))
    : h("p", { className: "quiet pad" }, "No change matches."), ...(list.length > 500 ? [h("p", { className: "quiet pad" }, `Showing the newest 500 of ${list.length}. Export for the rest.`)] : []));
}
function activityView() {
  drawEvents();
  const save = () => {
    const a = h("a", { href: URL.createObjectURL(new Blob([JSON.stringify(events.list, null, 2)], { type: "application/json" })), download: `${state.network}-activity.json` });
    a.click();
    URL.revokeObjectURL(a.href);
  };
  return [head("Activity", "Everything that ever changed on this network, and who signed it.", h("button", { onclick: save }, "Export as JSON")),
    cols(h("section", { className: "card flush" }, h("div", { className: "tools" },
      h("input", { type: "search", value: sought, placeholder: "Search changes", "aria-label": "Search changes", oninput: (e) => { sought = e.target.value; drawEvents(); } }),
      h("label", { className: "inline" }, "Show", h("select", { onchange: (e) => { kind = e.target.value; drawEvents(); } }, Object.entries(kinds).map(([k, t]) => h("option", { value: k, selected: k === kind }, t))))),
    eventList),
    help("Why this list can be trusted", "Each change is signed by an admin's key and chained to the one before it.", "This page rebuilds the list from those signatures, on this computer. A server cannot add, alter or drop a line without it showing."))];
}

function serversView() {
  const look = (s) => (!s.working ? "bad" : s.state === "active" ? "on" : s.state.startsWith("standby") ? "on" : "wait");
  return [head("Servers", "Servers pass messages between your devices. They cannot read the traffic, add a device or change a rule."),
    cols([state.away && setup.awayCard(), h("section", { className: "card flush" }, table(["Address", "State", "knock", ""], state.servers.map((s) => [h("strong", { className: "num" }, s.addr), h("span", { className: "state " + look(s) }, s.state[0].toUpperCase() + s.state.slice(1)),
      [s.knock ? h("span", { className: "num" }, s.knock) : unsaid(), s.old && [" ", h("span", { className: "chip" }, "older")]], setup.serverActs(s)]))),
      state.advice && h("p", { className: "banner note" }, state.advice),
      state.servers.some((s) => s.old) && card("Update a server", h("p", {}, state.servers.length > 2 ? "Another server or this computer has a newer knock. Run this on each server marked older, one after the other. It makes sure first that the others can go on meanwhile."
        : `${state.servers.length > 1 ? "Another server or this" : "This"} computer has a newer knock. Run this on ${state.servers.length > 1 ? "the server marked older" : "the server"}. Nothing can be changed for the few seconds that it restarts, and devices that are connected to each other stay connected.`), command("sudo knock-server update")),
      state.servers.some((s) => s.by_hand) && card("Update a server by hand", h("p", {}, `A server from before 0.8.0 has no command to update itself. Install the newer package on ${state.servers.filter((s) => s.by_hand).map((s) => s.addr).join(", ")} once${state.servers.length > 1 ? ", on one machine after the other" : ""}.`)),
      !state.away && setup.serverCard()],
    help("How many do I need?", "One is enough to start. If it fails, devices that are connected stay connected, but nothing can be changed until it is back.",
      "Three, on different machines, let any one of them fail without anyone noticing."))];
}

function settingsView() {
  const row = (k, v, note) => [h("dt", {}, k), h("dd", {}, v, note && h("small", {}, note))];
  const key = (v) => [h("code", { title: v }, short(v)), " ", copy(v)];
  return [head("Settings", "Facts about this network, and how people sign in."),
    cols([card("This network",
      h("dl", { className: "facts wide" }, row("Name", state.network, `Devices are reachable as name.${state.network}.internal`), row("Addresses", h("span", { className: "num" }, state.range)),
        row("Network ID", key(state.id), "The hash of the first signed entry. Devices accept only a history that starts there."),
        row("Latest entry", key(state.head), `${plural(state.entries, "signed change")} so far.`),
        row("You sign as", `${state.me.name}, ${roleOf(state.me).toLowerCase()}`), row("Your admin key", key(state.admin), "The public half. The private half is in a file on this computer: back it up, because losing it means losing control of the network."),
        row("Where the key is", h("code", {}, state.key_file), state.kit.locked ? "It needs a passphrase, so a copy of the file is not a copy of the key." : "It has no passphrase. Give it one under Admins."))),
    setup.signInCard(),
    card("The join link", h("p", {}, "This link is safe to share. A device that is given it waits here until you let it in, and someone who is to become an admin makes their key with it."),
      h("div", { className: "command plain" }, h("code", {}, state.join_link), copy(state.join_link)), terminal("sudo knk join " + state.join_link)),
    setup.programCard()],
    help("Keep the admin key safe", "Whoever holds the file with your admin key controls the network. Keep a copy somewhere safe and offline.", "Under Admins you can give other people keys of their own, with limits.",
      h("a", { href: "#admins", className: "button" }, "Go to admins")))];
}

const roles = { owner: "Owner", manager: "Manager", enroller: "Enroller" };
const roleHelp = { owner: "everything, including who the admins are", manager: "devices, groups, rules and networks", enroller: "lets devices in, only into the groups you name" };
const kindHelp = { rules: "Replacing the access rules", groups: "Changing a device's groups", networks: "Adding or removing a network, an exit or DNS servers", devices: "Removing a device or changing when it expires", admins: "Adding, changing or removing admins, and this setting itself" };
const roleOf = (a) => roles[a.role] + (a.role === "enroller" ? ` for ${showGroups(a.groups)}` : "");
const roleField = (now) => choose("Role", "role", Object.keys(roles).map((r) => [r, `${roles[r]}: ${roleHelp[r]}`]), now);

async function signDialog(p) {
  let v;
  try { v = await api("proposal-check", { id: p.id }); } catch (e) { return say(e.message, true); }
  const act = (b) => run(b, "proposal-sign", { id: p.id, confirmed: v.id }, (c) => { showChanges("Signed and made", c); return `Signed. ${v.text}.`; });
  const content = [h("p", {}, h("strong", {}, v.by), ` proposed this ${when(p.at)}. `, p.can_sign ? "Your signature makes it happen. Every device checks that two different admins signed." : p.mine ? "It waits for another admin. You cannot be the second to sign your own proposal." : "Your role cannot sign this kind of change."),
    (v.notes ?? []).map((n) => h("p", { className: "banner warn" }, "Note: " + n)),
    v.rules !== undefined && v.rules !== "" && [h("h3", {}, "The rules would be")], v.rules ? h("pre", { className: "secret" }, v.rules) : null,
    h("h3", {}, "What it changes"), changes(v.changes)];
  if (p.can_sign) sure(v.text, "Sign as second admin", "main", act, ...content);
  else ask(v.text, ...content, actions(cancel("Close")));
  $("dialog").classList.add("wide");
}
function adminDialog(a) {
  ask(`Role of ${a.name}`, form("role", (v, b) => run(b, "admin-set", { key: a.key, name: a.name, role: v.role, groups: groups(v.groups) }, `${a.name} has a new role.`),
    roleField(a.role), field("Groups, for an enroller", "groups", { value: (a.groups ?? []).join(", ") }, "The only groups an enroller may put devices in."), problem(),
    actions(h("button", { className: "main" }, "Set role"), cancel())));
}
function adminAddDialog() {
  ask("Add an admin", lede("An admin is a person who may sign changes. Each has a key of their own, made on their own computer, so the secret half never travels."),
    steps([["They open knock on their computer and choose Help manage a network", "It asks for this link, which is not a secret, and makes their key.", h("div", { className: "command plain" }, h("code", {}, state.join_link), copy(state.join_link)), terminal("knk admin new " + state.join_link)],
      ["They tell you the key", "Check by voice or in person that it is really theirs. A chat program could swap it."],
      ["You add it here", null, form("admin", (v, b) => run(b, "admin-set", { key: v.key, name: v.name, role: v.role, groups: groups(v.groups) }, `Added ${v.name}.`),
        field("Their key", "key", { required: true, className: "code" }), h("div", { className: "row" }, field("Name", "name", { required: true, placeholder: "sam" }), roleField("manager")),
        field("Groups, for an enroller", "groups", { placeholder: "guests" }), problem(), actions(h("button", { className: "main" }, "Add admin"), cancel()))]]));
  $("dialog").classList.add("wide");
}
function adminsView() {
  const owner = state.me.role === "owner";
  const ending = (p) => sure(p.mine ? "Withdraw your proposal?" : "Reject this proposal?", p.mine ? "Withdraw" : "Reject", "remove", (b) => run(b, "proposal-reject", { id: p.id }, "Ended the proposal."), h("p", {}, p.text + "."), h("p", {}, "Nothing changes. It can be proposed again."));
  const boxes = state.kinds.map((k) => h("label", { className: "check" }, h("input", { type: "checkbox", value: k, checked: state.two_person.includes(k), disabled: !owner }), h("span", {}, kindHelp[k])));
  const saveTwo = (b) => run(b, "two-person", { kinds: boxes.map((l) => l.firstElementChild).filter((c) => c.checked).map((c) => c.value) }, "Saved which changes need two admins.");
  return [head("Admins", "The people who may change this network. You are one of them.", owner && add("Add an admin", adminAddDialog)),
    cols([state.proposals.length ? h("section", { className: "card flush attn" }, h("h2", {}, icon("bell"), "Waiting for a second admin"),
      table(["Change", "Proposed by", "Lapses", ""], state.proposals.map((p) => [p.text, [p.by, p.mine && h("span", { className: "quiet" }, " (you)")], until(p.lapses),
        [h("button", { className: p.can_sign ? "small main" : "small", onclick: () => signDialog(p) }, p.can_sign ? "Look and sign" : "Look"), (p.mine || p.can_sign) && h("button", { className: "small remove", onclick: () => ending(p) }, p.mine ? "Withdraw" : "Reject")]]))) : null,
    h("section", { className: "card flush" }, h("h2", {}, "Who can sign changes"),
      table(["Name", "Role", "Key", ""], state.admins.map((a) => [[h("strong", {}, a.name), a.me && h("span", { className: "chip" }, "you")], [roleOf(a), a.founding && h("small", { className: "quiet" }, " (may change the servers)")], [h("code", { title: a.key }, short(a.key)), " ", copy(a.key)],
        owner ? [h("button", { className: "small", onclick: () => adminDialog(a) }, "Change role"), h("button", { className: "small remove", onclick: () => sure(`Remove ${a.name}?`, `Remove ${a.name}`, "remove", (b) => run(b, "admin-remove", { key: a.key }, `Removed ${a.name}.`),
          h("p", {}, "Their key can never be an admin again, and what they proposed is dropped."), a.founding && h("p", {}, "This key was named when the network was created. Only such a key can change the list of servers, because servers check that list before they have anything else to go by.")) }, "Remove")] : ""]))),
    card([icon("kit"), "If this computer is lost or stolen"],
      lede("This computer holds your admin key. A recovery kit is a second owner key on paper or a USB stick: with it, another computer takes over and removes this one's key."),
      state.kit.file ? h("p", { className: "banner warn" }, "Your recovery kit is still on this computer, where it protects nothing. Print it or move it to a USB stick, keep that somewhere safe, then delete the file: ", h("code", {}, state.kit.file))
        : state.kit.admin ? h("p", { className: "fact yes" }, icon("ok"), h("span", {}, "A recovery kit was made here and is no longer on this computer. Its key is the admin ", h("strong", {}, state.kit.admin), "."))
        : h("p", { className: "fact no" }, icon("bad"), h("span", {}, "No recovery kit was made on this computer. If its key is lost and no other owner exists, nobody can ever change the network again.")),
      h("p", { className: "fact " + (state.kit.locked ? "yes" : "no") }, icon(state.kit.locked ? "lock" : "key"), h("span", {}, state.kit.locked ? "The admin key on this computer needs a passphrase, so a copy of its file is not a copy of the key." : "The admin key on this computer has no passphrase: anyone who can read its file, or a backup of it, has the key.")),
      actions(setup.keyActs()),
      owner && !state.kit.file && actions(h("button", { onclick: () => sure("Make a recovery kit?", "Make the kit", "main", async (b) => {
        let made;
        await run(b, "kit-make", {}, (x) => { made = x; });
        if (made) next("Your recovery kit", lede(made.waiting ? "The kit is written. Its key works once a second admin has signed it, under Waiting for a second admin." : "It is a text file with a new owner key and the steps to use it."),
          h("code", { className: "secret" }, made.file),
          steps([["Print it, or move it to a USB stick", "Keep that somewhere safe, away from this computer."], ["Delete the file from this computer", "Next to the admin key it protects nothing. This page reminds you until it is gone."], ["If this computer is ever lost", "On another one, open knock, choose Take over with a recovery kit, and paste the long line from the kit.", terminal("knk recover -")]]),
          actions(cancel("Done")));
      }, h("p", {}, "This adds a new owner key to the network and writes it to a file on this computer. The key is never shown on this page."), state.kit.admin && h("p", {}, `The earlier kit's key, ${state.kit.admin}, keeps working. Remove it in the list above if that kit is lost.`)) }, state.kit.admin ? "Make another kit" : "Make a recovery kit"))),
    card("Changes that need two admins",
      lede("For these, one admin proposes and a different one signs. One stolen or careless key is then not enough."),
      h("div", { className: "checks" }, boxes), owner ? actions(h("button", { className: "main", onclick: (e) => saveTwo(e.target) }, "Save")) : h("p", { className: "quiet" }, "Only an owner can change this."))],
    help("Roles in plain words", h("dl", { className: "facts" }, Object.keys(roles).flatMap((r) => [h("dt", {}, roles[r]), h("dd", {}, roleHelp[r])])),
      "Every device checks what a key's role allows. A server cannot let a key do more.", "Add a second owner, so that one lost key does not lose the network."))];
}

function warning() {
  if (state.away) return state.away.other ? "Another server is where this network's server was, and this computer does not know it. Devices that are connected to each other stay connected. See Servers."
    : `${lack(" of this network")}. Devices that are connected to each other stay connected, and the rules keep working. This page shows what this computer knew last. See Servers.`;
  const names = (key) => state.devices.filter((d) => d[key]).map((d) => d.name).join(", ");
  const forked = names("forked"), ahead = names("ahead");
  const hiding = "the server may be hiding a change, such as a removed device. Find out before you let anyone in.";
  if (forked) return `The server gave a different network history to: ${forked}. So ${hiding}`;
  const down = state.servers.filter((s) => !s.working && !s.state.startsWith("removed")).map((s) => s.addr).join(", ");
  if (ahead) return `These devices have network changes that this page has not received: ${ahead}. If this stays, ${hiding}`;
  if (down) return `The active server cannot reach ${down}. The network keeps working, but repair or replace it before another one fails. See Servers.`;
  return "";
}

// What can be added, from anywhere.
const adds = () => [
  ["devices", "Device", "A laptop, a phone or a server", addDevice],
  ["rules", "Rule", "Let one thing open another", () => writeRule()],
  ["share", "Guest", "Share one device with someone outside", () => shareDialog()],
  ["networks", "Network behind a device", "A printer or an office network", networkDialog],
  ["exit", "Exit", "Internet traffic through one device", exitDialog],
  ["dns", "DNS servers", "Who answers for which names", dnsDialog],
  state.me.role === "owner" && ["admins", "Admin", "Someone else who may sign changes", adminAddDialog],
].filter(Boolean);
function menu(open) {
  const m = $("addmenu");
  m.hidden = !open;
  $("add").setAttribute("aria-expanded", String(open));
  if (open) m.replaceChildren(...adds().map(([ic, title, text, act]) => h("button", { type: "button", onclick: () => { menu(false); act(); } }, icon(ic), h("span", {}, h("strong", {}, title), h("small", {}, text)))));
}
$("add").prepend(icon("plus"));
$("add").onclick = () => state && !state.planning && menu($("addmenu").hidden);
addEventListener("click", (e) => { if (!e.target.closest(".menu")) menu(false); });
addEventListener("keydown", (e) => { if (e.key === "Escape") menu(false); });

// Find anything: sections, devices and the things people do most.
function palette() {
  const d = $("palette");
  const go = (hash) => () => { location.hash = hash; };
  const items = [
    ...[...document.querySelectorAll("nav a")].map((a) => ({ text: a.querySelector("span").textContent, hint: "Go to", act: go(a.hash) })),
    ...adds().map(([, title, text, act]) => ({ text: "Add: " + title, hint: text, act })),
    { text: "Send an invite link", hint: "Do", act: inviteDialog },
    { text: "Test a connection", hint: "Do", act: () => { accessMode = "test"; location.hash = "access"; render(true); } },
    { text: "Switch between light and dark", hint: "Do", act: () => $("theme").click() },
    ...state.devices.map((x) => ({ text: x.name, hint: `Device, ${x.ip}${x.owner ? ", " + x.owner : ""}`, act: () => deviceDrawer(x.name) })),
    ...state.routes.map((r) => ({ text: r.name, hint: r.exit ? "Exit" : `Network ${r.prefix}`, act: go("networks") })),
  ];
  let at = 0, found = items;
  const list = h("ul", { role: "listbox", id: "found" });
  const pick = (i) => { d.close(); found[i]?.act(); };
  const draw = () => list.replaceChildren(...found.slice(0, 12).map((it, i) => h("li", { role: "option", id: "found" + i, "aria-selected": String(i === at), onclick: () => pick(i), onmousemove: () => { if (at !== i) { at = i; draw(); } } }, h("span", {}, it.text), h("small", {}, it.hint))),
    ...(found.length ? [] : [h("li", { className: "quiet" }, "Nothing matches.")]));
  const input = h("input", { type: "text", placeholder: "A device, a page or something to do", "aria-label": "Find anything", "aria-controls": "found", autocomplete: "off", spellcheck: false,
    oninput: () => { const q = input.value.trim().toLowerCase(); found = items.filter((it) => (it.text + " " + it.hint).toLowerCase().includes(q)); at = 0; draw(); },
    onkeydown: (e) => {
      const n = Math.min(found.length, 12);
      if (e.key === "ArrowDown" && n) { at = (at + 1) % n; draw(); e.preventDefault(); }
      if (e.key === "ArrowUp" && n) { at = (at + n - 1) % n; draw(); e.preventDefault(); }
      if (e.key === "Enter") { pick(at); e.preventDefault(); }
    } });
  draw();
  d.replaceChildren(input, list);
  d.showModal();
}
$("find").prepend(icon("search"));
$("find").onclick = () => state && !state.planning && palette();
if (/Mac|iPhone|iPad/.test(navigator.platform)) $("find").querySelector("kbd").textContent = "⌘K";
addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k" && state && !state.planning && !$("dialog").open) { e.preventDefault(); if ($("palette").open) $("palette").close(); else palette(); }
});
for (const d of document.querySelectorAll("dialog")) d.addEventListener("click", (e) => { if (e.target === d && (d.id === "palette" || d.className === "drawer")) d.close(); });
for (const a of document.querySelectorAll("nav a")) a.prepend(icon(a.dataset.icon));

// The page is dark until someone chooses otherwise.
function theme(set) {
  if (set) localStorage.setItem("theme", set);
  const now = localStorage.getItem("theme") ?? "dark";
  document.documentElement.dataset.theme = now;
  $("theme").replaceChildren(icon(now === "dark" ? "sun" : "moon"));
  $("theme").title = now === "dark" ? "Light colours" : "Dark colours";
  $("theme").setAttribute("aria-label", `Switch to ${now === "dark" ? "light" : "dark"} colours`);
  return now;
}
theme();
$("theme").onclick = () => theme(theme() === "dark" ? "light" : "dark");

// The menu can be made small: icons only, and more room for the page. A
// click on the logo does it, and another brings the names back. It starts
// small where the window is not wide, until someone chooses. On a narrow
// screen the menu is a row on top, and the logo leads to the first page.
const tight = matchMedia("(max-width: 1100px)"), row = matchMedia("(max-width: 820px)");
function sideMenu(set) {
  if (set) localStorage.setItem("menu", set);
  const small = (localStorage.getItem("menu") ?? (tight.matches ? "small" : "wide")) === "small";
  document.documentElement.dataset.menu = small ? "small" : "wide";
  const b = $("menu"), mac = /Mac|iPhone|iPad/.test(navigator.platform);
  b.querySelector(".turn").replaceChildren(icon("menusmall"));
  if (row.matches) {
    for (const a of ["role", "title", "aria-expanded"]) b.removeAttribute(a);
  } else {
    b.setAttribute("role", "button");
    b.setAttribute("aria-expanded", String(!small));
    b.title = `${small ? "Show the names in the menu" : "Make the menu small"} (${mac ? "⌘" : "Ctrl "}B)`;
  }
  // With the names hidden, pointing at an icon has to say what it is.
  for (const a of document.querySelectorAll("nav a")) {
    if (small) a.title = a.querySelector("span").textContent; else a.removeAttribute("title");
  }
  return small;
}
sideMenu();
const turnMenu = () => {
  sideMenu(sideMenu() ? "wide" : "small");
  // A drawing that fits itself to the page has to hear that the page grew.
  setTimeout(() => dispatchEvent(new Event("resize")), 220);
};
$("menu").onclick = (e) => { if (!row.matches) { e.preventDefault(); turnMenu(); } };
$("menu").onkeydown = (e) => { if (e.key === " " && !row.matches) { e.preventDefault(); turnMenu(); } };
for (const m of [tight, row]) m.addEventListener("change", () => sideMenu());
addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "b" && !row.matches && !e.target.closest?.("input, textarea, select, [contenteditable]") && !document.querySelector("dialog[open]")) { e.preventDefault(); turnMenu(); }
});

// The canvas draws all of this, and what is planned, and keeps unsigned edits
// to the rules in the plan, so that they outlive this page.
const setup = makeSetup({ h, icon, api, say, ask, sure, next, run, actions, cancel, problem, form, field, choose, steps, lede, command, card, panel, cols, help, head, table, copy, short, plural, ago, when, groups, add, groupNames, forPhone,
  refresh: (force) => refresh(force), state: () => state, dialog: () => $("dialog"), section: () => section() });
const canvas = makeCanvas({ unheard, h, svg, icon, shapes, api, say, ask, sure, next, run, actions, cancel, problem, form, field, choose, steps, lede, command, changes, plural, when, SERVICES, whatText, whoText, readRules, showGroups, terminal, forPhone, copy, create: (name) => setup.createDialog(name),
  status, deviceDrawer, removeDialog, shareDialog, explain, addNetwork, state: () => state, events: () => events,
  rules: { get: () => draft ?? state.policy, raw: () => draft, set: (text) => { draft = text; shown.view = ""; } } });

// Workflows are this computer's, like its log destinations; what they prepared is signed with the dialogs of this page.
const flows = makeWorkflows({ h, icon, api, say, ask, sure, run, actions, cancel, problem, form, field, lede, cols, help, head, table, changes, plural, ago, when, showGroups, removeDialog, groupNames,
  render: () => render(), state: () => state, dialog: () => $("dialog"), section: () => section() });

const views = { start: () => setup.startView(), here: () => setup.hereView(), canvas: () => [canvas.root], overview: overviewView, devices: devicesView, groups: groupsView, invites: invitesView, access: accessView, rules: rulesView, networks: networksView, activity: activityView, workflows: () => flows.view(), admins: adminsView, servers: serversView, settings: settingsView };
// Until a network exists there is where to start, the canvas and this computer.
const BEFORE = ["start", "canvas", "here"];
function section() {
  const at = location.hash.slice(1);
  if (state?.planning) return BEFORE.includes(at) ? at : "start";
  return at in views && at !== "start" ? at : "overview";
}
function render(force = false) {
  if (!state) return;
  const online = state.devices.filter((d) => d.online).length, at = section();
  document.title = `${state.waiting.length ? `(${state.waiting.length}) ` : ""}${state.network || "A new network"}, knock-knock`;
  document.body.classList.toggle("planning", !!state.planning);
  $("page").classList.toggle("board", at === "canvas");
  $("network").textContent = state.network || "A new network";
  $("summary").textContent = state.planning ? (state.unknown ? "Waiting for an owner" : "Not built yet") : state.away ? lack() : `${online} of ${plural(state.devices.length, "device")} online`;
  $("me").replaceChildren(h("span", { className: "avatar me" }, state.me.name.slice(0, 1).toUpperCase()), h("span", {}, h("strong", {}, state.me.name), h("small", {}, roles[state.me.role] + ", on this computer")));
  if ($("warning").textContent !== warning()) $("warning").textContent = warning();
  const counts = { devices: state.devices.length, groups: groupNames().length, invites: state.invites.length, rules: state.rules, routes: state.routes.length, servers: state.servers.length, proposals: state.proposals.length, prepared: flows.waiting() };
  for (const c of document.querySelectorAll("[data-count]")) {
    const now = String(counts[c.dataset.count] || "");
    if (c.textContent === now) continue;
    const had = c.textContent !== "" || moved.drawn;
    c.textContent = now;
    if (had && now) again(c, "tick");
  }
  const turned = new Set(state.devices.filter((d) => moved.online.has(d.name) && moved.online.get(d.name) !== d.online).map((d) => d.name));
  moved.online = new Map(state.devices.map((d) => [d.name, d.online]));
  moved.drawn = true;
  // A device is newly waiting for approval: the logo nods.
  if (state.waiting.length > moved.waiting) again(document.querySelector(".brand img"), "knocks");
  moved.waiting = state.waiting.length;
  for (const a of document.querySelectorAll("nav a")) {
    if (a.hash === "#" + at) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  // While a dialog walks someone through adding a device, the knock shows there.
  $("waiting").hidden = !state.waiting.length || !!liveDialog;
  redraw($("waiting"), JSON.stringify([state.waiting, state.sign_in, state.sign_in_by_code]), drawWaiting, force);
  // A redraw keeps what was typed in a Groups field; the chips follow it.
  for (const f of $("waiting").querySelectorAll("form")) if (f.elements.groups) showOffer(f);
  liveDialog?.();
  // The canvas keeps its own drawing and changes only what changed.
  if (at === "canvas") {
    if ($("view").firstChild !== canvas.root) { shown.view = ""; $("view").replaceChildren(canvas.root); }
    return canvas.sync(force);
  }
  redraw($("view"), [at, accessMode, only, events.head].join() + JSON.stringify(at === "rules" ? state.policy : { ...state, waiting: state.waiting.length }), views[at], force);
  // A page that was just opened arrives; one that only caught up does not move.
  if (moved.at !== at + accessMode) again($("view"), "arrive");
  moved.at = at + accessMode;
  // A device that came or went since the last look says so where it is shown.
  if (turned.size) for (const e of $("view").querySelectorAll("[data-name]")) if (turned.has(e.dataset.name)) again(e, "turned");
}
// What the last drawing showed, to move only what changed.
const moved = { at: "", waiting: 0, online: new Map(), drawn: false, rules: null };
// A network that was just made, taken over or joined opens where it starts.
let wasPlanning;
function landed() {
  if (wasPlanning && state && !state.planning && BEFORE.includes(location.hash.slice(1)) && location.hash !== "#here") history.replaceState(null, "", "/#overview");
  wasPlanning = state?.planning;
}
addEventListener("hashchange", () => { render(true); $("page").scrollTo?.(0, 0); });
// A server that does not answer takes a few seconds to give up on.
setTimeout(() => { if (!state && !lockedNow && !stale) $("view").replaceChildren(h("p", { className: "quiet" }, "Looking for the network's servers…")); }, 1200);
await refresh();
setInterval(() => { if (!busy && !canvas.busy) refresh(); }, 5000);

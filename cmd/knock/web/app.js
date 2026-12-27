// All text from the network is inserted as text, never as HTML.
const $ = (id) => document.getElementById(id);
function h(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k in e && k !== "list") e[k] = v;
    else e.setAttribute(k, v);
  }
  e.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return e;
}

// The address holds the key to this page. Keep it for reloads of this tab only
// and take it out of the address bar and history.
if (/^#[A-Z0-9]{20,}$/.test(location.hash)) {
  sessionStorage.setItem("token", location.hash.slice(1));
  history.replaceState(null, "", "/#access");
}
const token = sessionStorage.getItem("token") ?? "";

async function api(path, body = {}) {
  let r;
  try {
    r = await fetch("/api/" + path, { method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    throw new Error("The dashboard has stopped. Run 'knock dashboard' again.");
  }
  const v = await r.json();
  if (!r.ok) throw new Error(v.error);
  return v;
}

function say(text, bad = false) {
  $("message").textContent = text;
  $("message").className = bad ? "bad" : "";
}

let state, asked = 0, busy = 0, stale = false;
async function refresh(force = false) {
  const n = ++asked;
  busy++;
  try {
    const got = await api("state");
    if (n !== asked) return; // a newer answer is on its way
    state = got;
    if (stale) say("");
    stale = false;
  } catch (e) {
    if (n !== asked) return;
    stale = true;
    return say(e.message, true);
  } finally {
    busy--;
  }
  render(force);
}

// redraw replaces what is in box if it changed, and keeps what someone typed.
// It waits while they are typing, unless it is forced.
const shown = {};
const keyOf = (e) => JSON.stringify([e.closest("form")?.dataset.key ?? e.closest("tr")?.firstElementChild.textContent, e.name || e.getAttribute("aria-label") || e.textContent]);
function redraw(box, now, draw, force) {
  const at = box.contains(document.activeElement) ? document.activeElement : null;
  if (shown[box.id] === now || (!force && at?.matches("input, textarea"))) return;
  shown[box.id] = now;
  const typed = new Map([...box.querySelectorAll("form input")].map((e) => [keyOf(e), e.value]));
  const focus = at && keyOf(at);
  box.replaceChildren(...draw().filter(Boolean));
  for (const e of box.querySelectorAll("form input")) e.value = typed.get(keyOf(e)) ?? e.value;
  if (focus) [...box.querySelectorAll("a, button, input, textarea")].find((e) => keyOf(e) === focus)?.focus({ preventScroll: true });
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
    if (place) place.textContent = e.message;
    else say(e.message, true);
  } finally {
    button.disabled = false;
  }
}

const groups = (s) => s.split(/[\s,]+/).map((g) => g.replace(/^@/, "")).filter(Boolean);
const showGroups = (gs) => (gs?.length ? gs.map((g) => "@" + g).join(" ") : "none");
const when = (t) => new Date(t).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
const plural = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

function ask(title, ...content) {
  const d = $("dialog");
  d.replaceChildren(h("h2", {}, title), ...content);
  d.setAttribute("aria-label", title);
  if (!d.open) d.showModal();
  return d;
}
const cancel = (text = "Cancel") => h("button", { type: "button", onclick: () => $("dialog").close() }, text);
const problem = () => h("p", { className: "alarm", role: "alert" });

// sure asks before act. Its button works only after a moment, so that a double
// click, or a click on something that just moved, confirms nothing.
function sure(title, label, look, act, ...content) {
  const b = h("button", { className: look, disabled: true, onclick: () => act(b) }, label);
  setTimeout(() => { b.disabled = false; }, 700);
  ask(title, ...content, problem(), h("div", { className: "actions" }, b, cancel()));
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
  return h("label", {}, text, hint && h("small", {}, hint), h("input", { name, autocomplete: "off", spellcheck: false, ...props }));
}
function table(heads, rows) {
  return h("div", { className: "scroll" }, h("table", { className: "list" },
    h("thead", {}, h("tr", {}, heads.map((t) => h("th", { scope: "col" }, t)))),
    h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c)))))));
}
function changes(list) {
  if (!list.length) return h("p", {}, "No device's access changes.");
  const most = 200;
  return h("div", {}, list.length > most && h("p", {}, `${list.length} pairs change. These are the first ${most}.`),
    table(["From", "To", "Gains", "Loses", "Can then open"], list.slice(0, most).map((c) => [c.from, c.to, c.gains || "–", c.loses || "–", c.result])));
}
function showChanges(title, list) {
  if (list.length) ask(title, h("p", {}, "This changed who can open what:"), changes(list), h("div", { className: "actions" }, cancel("Close")));
}

let order = []; // people stay where they are while others arrive
function drawWaiting() {
  const people = state.waiting.filter((w) => w.email), others = state.waiting.filter((w) => !w.email);
  order = [...order.filter((id) => people.some((w) => w.id === id)), ...people.map((w) => w.id).filter((id) => !order.includes(id))];
  people.sort((a, b) => order.indexOf(a.id) - order.indexOf(b.id));
  const admitted = (d) => `Approved ${d.name}. Its address is ${d.ip}.${d.note ? " " + d.note : ""}`;
  const groupField = () => field("Groups, if any", "groups", { placeholder: "servers, web" });
  const letIn = (w) => (v) => sure(`Let in ${w.name}?`, `Let in ${w.name}`, "main", (b) => run(b, "approve-person", { id: w.id, email: w.email, groups: groups(v.groups) }, admitted),
    h("p", {}, h("strong", {}, w.email), " signed in on this device and becomes its owner."),
    h("p", {}, groups(v.groups).length ? `It joins ${showGroups(groups(v.groups))}.` : "It joins no groups."));
  const names = others.map((w) => w.name);
  return [...people.map((w) => h("div", {}, h("h2", {}, `${w.name} is knocking`),
    form(w.id, letIn(w), h("p", { className: "who" }, h("strong", {}, w.email), h("br"), `signed in on it with ${new URL(state.sign_in).host}`), groupField(), h("button", {}, "Let it in")))),
  others.length && h("div", {}, h("h2", {}, names.length === 1 ? `${names[0]} is knocking` : `${names.length} devices are knocking: ${names.join(", ")}`),
    h("p", {}, "Type the code shown on the device itself. A name proves nothing, because anyone can choose it."),
    others.filter((w) => w.problem).map((w) => h("p", {}, `${w.name}: the sign-in does not count, because ${w.problem}.`)),
    form("code", (v, b, clear) => run(b, "approve", { code: v.code, groups: groups(v.groups) }, (d) => { clear(); return admitted(d); }),
      field("Code on the device", "code", { className: "code", required: true, placeholder: "XXXX-XXXX-XXXX-XXXX", maxLength: 24 }), groupField(), h("button", {}, "Let it in")))];
}

async function explain(from, to) {
  try {
    const v = await api("explain", { from, to });
    ask(`${from} to ${to}`, h("p", {}, `Can open: ${v.allow}`),
      h("ol", {}, v.rules.map((r) => h("li", {}, `Rule ${r.number}: `, h("code", {}, r.text)))),
      h("div", { className: "actions" }, h("button", { onclick: () => { $("dialog").close(); location.hash = "rules"; } }, "Edit rules"), cancel("Close")));
  } catch (e) {
    say(e.message, true);
  }
}

let picked; // the device whose access is listed, in a large network
const accessList = h("div");
function accessView() {
  const intro = h("div", { className: "head" }, h("div", {}, h("h2", {}, "Who can open what"),
    h("p", { className: "quiet" }, "Each row is a device and each column is where it wants to go. A green door is open for the services on it. Everything else is shut.")));
  if (!state.devices.length) return [intro, h("p", {}, "There are no devices yet."), h("button", { className: "main", onclick: inviteDialog }, "Invite a device")];
  if (!state.rules) intro.append(h("p", {}, "No rules exist, so every door is shut. ", h("a", { href: "#rules" }, "Write the first rule"), "."));
  if (!state.access) {
    const show = async (v) => {
      picked = v.device;
      try {
        const list = await api("access", { device: picked });
        if (picked === v.device) accessList.replaceChildren(list.length ? table(["From", "To", "Can open", ""], list.map((a) => [a.from, a.to, a.allow, h("button", { onclick: () => explain(a.from, a.to) }, "Why?")])) : h("p", {}, "Nothing is open to or from this device."));
      } catch (e) { accessList.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message)); }
    };
    if (picked) show({ device: picked });
    return [intro, form("access", show, field("Device", "device", { required: true, list: "names" }), nameList(), h("button", { className: "main" }, "Show access")), accessList];
  }
  const to = [...state.devices.map((d) => ({ name: d.name })), ...state.routes.map((r) => ({ name: r.name, via: r.via }))];
  const open = new Map(state.access.map((a) => [a.from + "/" + a.to, a.allow]));
  return [intro, h("div", { className: "scroll" }, h("table", { className: "doors" },
    h("thead", {}, h("tr", {}, h("td", { className: "self" }), to.map((t) => h("th", { scope: "col", className: t.via ? "net" : "" }, t.name)))),
    h("tbody", {}, state.devices.map((d) => h("tr", {}, h("th", { scope: "row" }, d.name), to.map((t) => {
      const allow = open.get(d.name + "/" + t.name);
      if (allow) return h("td", {}, h("button", { title: allow, "aria-label": `${d.name} can open ${allow} on ${t.name}. Show why.`, onclick: () => explain(d.name, t.name) }, h("span", {}, allow === "any" ? "everything" : allow)));
      const self = d.name === t.name || t.via === d.name;
      return h("td", { className: self ? "self" : "shut", title: self ? "" : `${d.name} cannot open anything on ${t.name}` });
    }))))))];
}

const nameList = () => h("datalist", { id: "names" }, state.devices.map((d) => h("option", { value: d.name })));

function devicesView() {
  const status = (d) => {
    if (d.forked) return h("span", { className: "alarm" }, "Has a different history");
    if (d.ahead) return h("span", { className: "alarm" }, "Has changes this page has not received");
    if (d.online) return d.behind ? "Online, waiting for the latest change" : "Online";
    return d.seen ? `Last seen ${when(d.seen)}` : "Not seen since the server started";
  };
  return [h("div", { className: "head" }, h("h2", {}, "Devices"), h("button", { className: "main", onclick: inviteDialog }, "Invite a device")),
    state.devices.length ? table(["Name", "Address", "Owner", "Groups", "State", "Added", ""], state.devices.map((d) => [h("strong", {}, d.name), d.ip, d.owner ?? "–", showGroups(d.groups), status(d), when(d.added), [
      h("button", { onclick: () => groupsDialog(d) }, "Set groups"), h("button", { className: "remove", onclick: () => removeDialog(d) }, "Remove")]])) : h("p", {}, "There are no devices yet. Invite the first one."),
    h("h3", {}, "Without a secret link"), h("p", {}, "Run this on the device. " + (state.sign_in ? "Its owner signs in there, and you approve it here." : "It shows a code, and you approve it here.")), h("code", { className: "secret" }, "sudo knock join " + state.join_link)];
}

function groupsDialog(d) {
  ask(`Groups for ${d.name}`, form("groups", (v, b) => run(b, "groups", { id: d.id, groups: groups(v.groups) }, (c) => { showChanges(`${d.name} is in new groups`, c); return `Set groups for ${d.name}.`; }),
    field("Groups", "groups", { value: (d.groups ?? []).join(", ") }, "Separate with commas. Rules refer to them as @name."), problem(),
    h("div", { className: "actions" }, h("button", { className: "main" }, "Set groups"), cancel())));
}
function removeDialog(d) {
  sure(`Remove ${d.name}?`, `Remove ${d.name}`, "remove", (b) => run(b, "revoke", { id: d.id }, (c) => { showChanges(`Removed ${d.name}`, c); return `Removed ${d.name}.`; }),
    h("p", {}, "Other devices stop talking to it as soon as they hear. It can come back only by enrolling again as a new device."));
}

function inviteDialog() {
  ask("Invite a device", form("invite", async (v, b) => {
    let made;
    await run(b, "invite", { uses: Number(v.uses), hours: Number(v.hours), groups: groups(v.groups) }, (x) => { made = x; });
    if (!made) return;
    ask("Your invite link", h("p", {}, "On the device, run ", h("code", {}, "sudo knock join -"), " and paste this link. It is shown only once. Anyone who has it can enroll, so keep it private."),
      h("code", { className: "secret" }, made.link),
      h("div", { className: "actions" }, h("button", { className: "main", onclick: async (e) => { await navigator.clipboard.writeText(made.link); e.target.textContent = "Copied"; } }, "Copy link"), cancel("Done")));
  },
  field("How many devices can use it", "uses", { type: "number", min: 1, max: 1000, value: 1, required: true }),
  field("Hours until it expires", "hours", { type: "number", min: 1, max: 8760, value: 24, required: true }),
  field("Groups, if any", "groups", {}, "Every device that uses the link joins these."), problem(),
  h("div", { className: "actions" }, h("button", { className: "main" }, "Create link"), cancel())));
}
function invitesView() {
  return [h("div", { className: "head" }, h("h2", {}, "Invites"), h("button", { className: "main", onclick: inviteDialog }, "Invite a device")),
    state.invites.length ? table(["ID", "Used", "Expires", "Groups", ""], state.invites.map((i) => [h("code", {}, i.id), `${i.used} of ${i.uses}`, when(i.expires), showGroups(i.groups),
      h("button", { className: "remove", onclick: () => sure(`Cancel invite ${i.id}?`, "Cancel invite", "remove", (b) => run(b, "revoke-invite", { id: i.id }, "Cancelled the invite."), h("p", {}, "Its link stops working. Devices that already used it stay enrolled.")) }, "Cancel invite")])) : h("p", {}, "No invite can be used right now.")];
}

function addNetwork(v, button, clear, confirmed = "") {
  return run(button, "route-add", { ...v, confirmed }, (r) => {
    if (!r.confirm) clear();
    if (!r.confirm) return `Added ${v.name}. On ${v.via}, start knock with: sudo knock up --router. Then allow it in the rules.`;
    sure(`Give access to ${v.name}?`, "Add network", "main", (b) => addNetwork(v, b, clear, r.confirm.id),
      h("p", {}, "Existing rules already use this name and would apply at once:"), h("ol", {}, r.confirm.rules.map((t) => h("li", {}, h("code", {}, t)))), changes(r.confirm.changes));
  });
}
function networksView() {
  return [h("h2", {}, "Networks behind devices"),
    h("p", { className: "quiet" }, "Reach things that cannot run knock, such as a printer or an office network, through a Linux device that is there."),
    state.routes.length ? table(["Name", "Network", "Through", ""], state.routes.map((r) => [h("strong", {}, r.name), r.prefix, r.via,
      h("button", { className: "remove", onclick: () => sure(`Remove ${r.name}?`, `Remove ${r.name}`, "remove", (b) => run(b, "route-remove", { name: r.name }, (c) => { showChanges(`Removed ${r.name}`, c); return `Removed ${r.name}.`; }),
        h("p", {}, `Devices can no longer reach ${r.prefix} through ${r.via}. Rules that name it apply again if you add a network with this name.`)) }, "Remove")])) : null,
    h("h3", {}, "Add one"),
    state.devices.length ? form("network", addNetwork,
      field("Name", "name", { required: true, placeholder: "printer" }), field("Address or network", "prefix", { required: true, placeholder: "192.168.1.20" }),
      field("Through device", "via", { required: true, list: "names" }), nameList(), h("button", { className: "main" }, "Add network")) : h("p", {}, "Enroll a device first.")];
}

let draft; // unsaved rules survive switching sections
const previewed = h("div");
function rulesView() {
  const text = h("textarea", { value: draft ?? state.policy, spellcheck: false, "aria-label": "Rules", oninput: () => { draft = text.value; discard.hidden = false; previewed.replaceChildren(); } });
  const reset = () => { draft = undefined; previewed.replaceChildren(); shown.view = ""; };
  const discard = h("button", { hidden: draft === undefined, onclick: () => { reset(); render(true); } }, "Discard edits");
  if (draft === undefined) previewed.replaceChildren();
  const check = async (e) => {
    const checked = draft = text.value;
    discard.hidden = false;
    e.target.disabled = true;
    try {
      const v = await api("policy-check", { text: checked });
      if (draft !== checked) return; // edited meanwhile
      previewed.replaceChildren(h("h3", {}, "What would change"), ...v.notes.map((n) => h("p", {}, "Note: " + n)), changes(v.changes),
        h("div", { className: "actions" }, h("button", { className: "main", onclick: (e) => run(e.target, "policy-apply", { text: checked, id: v.id }, () => { reset(); return "Applied the rules. Devices enforce them as soon as they receive them."; }) }, "Apply rules")));
      previewed.scrollIntoView({ block: "nearest" });
    } catch (e) {
      previewed.replaceChildren(h("p", { className: "alarm", role: "alert" }, e.message));
    } finally { e.target.disabled = false; }
  };
  return [h("h2", {}, "Rules"), h("p", { className: "quiet" }, "One rule per line. Anything no rule allows is refused."), text,
    h("div", { className: "actions" }, h("button", { onclick: check }, "Preview changes"), discard), previewed];
}

function warning() {
  const names = (key) => state.devices.filter((d) => d[key]).map((d) => d.name).join(", ");
  const forked = names("forked"), ahead = names("ahead");
  const hiding = "the server may be hiding a change, such as a removed device. Find out before you let anyone in.";
  if (forked) return `The server gave a different network history to: ${forked}. So ${hiding}`;
  const down = state.servers.filter((s) => !s.working).map((s) => s.addr).join(", ");
  if (ahead) return `These devices have network changes that this page has not received: ${ahead}. If this stays, ${hiding}`;
  if (down) return `The active server cannot reach ${down}. The network keeps working, but repair or replace it before another one fails. See "knock server list".`;
  return "";
}

function servers() {
  const active = state.servers.find((s) => s.state === "active");
  if (state.servers.length === 1) return `Server ${state.servers[0].addr}.`;
  return `${plural(state.servers.length, "server")}${active ? `, ${active.addr} is active` : ""}.`;
}

const views = { access: accessView, devices: devicesView, networks: networksView, invites: invitesView, rules: rulesView };
const section = () => (location.hash.slice(1) in views ? location.hash.slice(1) : "access");
function render(force = false) {
  if (!state) return;
  const online = state.devices.filter((d) => d.online).length, at = section();
  document.title = `${state.waiting.length ? `(${state.waiting.length}) ` : ""}${state.network}, knock-knock`;
  $("network").textContent = state.network;
  $("summary").textContent = `${plural(state.devices.length, "device")}, ${online} online. ${servers()}`;
  if ($("warning").textContent !== warning()) $("warning").textContent = warning();
  for (const a of document.querySelectorAll("nav a")) {
    if (a.hash === "#" + at) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  $("waiting").hidden = !state.waiting.length;
  redraw($("waiting"), JSON.stringify([state.waiting, state.sign_in]), drawWaiting, force);
  redraw($("view"), at + JSON.stringify(at === "rules" ? state.policy : { ...state, waiting: null }), views[at], force);
}
addEventListener("hashchange", () => { say(""); render(true); });
await refresh();
setInterval(() => { if (!busy) refresh(); }, 5000);

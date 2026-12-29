// Everything that moves on the page. Nothing here talks to a network: the
// demonstration, the diagram and the terminal play what is written below, and
// the recordings are files next to this one.
document.documentElement.classList.add("js");
const still = matchMedia("(prefers-reduced-motion: reduce)");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
// watch calls fn with whether el is on screen, each time that changes.
const watch = (el, fn, part = 0.35) => new IntersectionObserver((es) => es.forEach((e) => fn(e.isIntersecting)), { threshold: part }).observe(el);

// On a small screen the links in the top bar are behind a button.
const menu = document.querySelector(".menu"), nav = document.getElementById("nav");
if (menu) {
  const open = (on) => { nav.classList.toggle("open", on); menu.setAttribute("aria-expanded", String(on)); };
  menu.addEventListener("click", () => open(!nav.classList.contains("open")));
  nav.addEventListener("click", (e) => { if (e.target.closest("a")) open(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && nav.classList.contains("open")) { open(false); menu.focus(); } });
}
// One main button in view: the one in the top bar takes over when the first has scrolled away.
const links = document.querySelector(".hero .links");
if (links) watch(links, (on) => document.documentElement.classList.toggle("past", !on), 0);

// Each time another section reaches the middle of the window, the bird that
// follows the page (bird.js) is told, and knocks. Scrolling fast past several
// counts once.
let knocked = -Infinity;
function knockKnock() {
  const now = performance.now();
  if (now - knocked < 2500) return;
  knocked = now;
  document.dispatchEvent(new CustomEvent("knock-knock"));
}
if ("IntersectionObserver" in window) {
  const arriving = new IntersectionObserver((es) => { if (es.some((e) => e.isIntersecting)) knockKnock(); }, { rootMargin: "-45% 0px -45% 0px" });
  document.querySelectorAll("main > section").forEach((s) => arriving.observe(s));
}

// The first screen: what the devices answer to a server that was taken over.
// #n is the next place in the list of changes. A refused entry never takes it.
const moves = {
  add: { tag: "visitor", what: (n) => `#${n}  Add device “visitor” at 100.80.0.9`, sig: "signed by: nobody", says: "refused: no valid signature",
    moral: "Refused by all five devices. The server can send whatever it likes, but only an admin's signature makes a device." },
  move: { tag: "nas", what: (n) => `#${n}  nas is now at 203.0.113.66`, sig: "signed by: the server", says: "refused: not the nas's key",
    moral: "Refused. Each device signs where it can be reached, and WireGuard checks who answers there." },
  open: { tag: "a rule", what: (n) => `#${n}  allow * -> nas: any`, sig: "signed by: the server", says: "refused: not an admin's key",
    moral: "Refused. Rules are signed too, and every device enforces them itself, so there is no central switch to flip." },
  admin: { tag: "a rule", ok: true, what: (n) => `#${n}  allow nas -> laptop: tcp/22`, sig: "signed by: ana (owner)", says: "accepted: an admin's key",
    moral: "Accepted by all five: the nas may now open SSH on the laptop. Same server, but signed with a key that never left the admin's computer." },
  shut: { tag: "a rule", ok: true, what: (n) => `#${n}  remove: allow nas -> laptop: tcp/22`, sig: "signed by: ana (owner)", says: "accepted: an admin's key",
    moral: "Accepted, and the arrow is gone again. Taking access away is a signed change like any other." },
};
const demo = document.getElementById("demo");
if (demo) {
  const $ = (id) => document.getElementById(id);
  const packet = $("packet"), devs = [...demo.querySelectorAll(".hosts .host")], buttons = [...demo.querySelectorAll("[data-move]")];
  const admin = demo.querySelector("[data-move=admin]");
  let run = 0, next = 14, signed = false, touched = false;
  // The way out of the server: along its link, then up towards the devices.
  const way = [[316, 262], [256, 262], [256, 170]], inside = [256, 112];
  const put = ([x, y]) => packet.setAttribute("transform", `translate(${x.toFixed(1)} ${y.toFixed(1)})`);
  const slide = (from, to, ms, mine) => new Promise((done) => {
    const t0 = performance.now();
    const step = (t) => {
      if (mine !== run) return done();
      const k = Math.min(1, Math.max(0, (t - t0) / ms)), e = k * k * (3 - 2 * k);
      put([from[0] + (to[0] - from[0]) * e, from[1] + (to[1] - from[1]) * e]);
      k < 1 ? requestAnimationFrame(step) : done();
    };
    requestAnimationFrame(step);
  });
  const play = async (name) => {
    const m = moves[name === "admin" && signed ? "shut" : name], mine = ++run, quick = still.matches;
    const late = async (ms) => { if (!quick) await wait(ms); return mine !== run; };
    const state = (...c) => { demo.className = ["sheet", signed && "signed", m.ok && "by-admin", ...c].filter(Boolean).join(" "); };
    for (const x of buttons) x.setAttribute("aria-pressed", String(x.dataset.move === name));
    for (const d of devs) d.setAttribute("class", "host asked");
    packet.querySelector("text").textContent = m.tag;
    $("what").textContent = m.what(next); $("sig").textContent = m.sig;
    $("ask").textContent = m.ok ? "Now you are the admin. Your key signs the change." : "You have taken over the server. Try to break in.";
    const [verdict, why] = m.says.split(": ");
    $("verdict").textContent = verdict; $("verdict2").textContent = why; $("moral").textContent = "";
    put(quick ? way[2] : way[0]);
    state("sending");
    if (await late(350)) return;
    if (!quick) {
      await slide(way[0], way[1], 700, mine);
      await slide(way[1], way[2], 380, mine);
      if (m.ok) await slide(way[2], inside, 480, mine);
      if (mine !== run) return;
    }
    state(m.ok ? "accepted" : "refused", name);
    for (const d of devs) {
      if (await late(110)) return;
      d.setAttribute("class", "host " + (m.ok ? "yes" : "no"));
    }
    if (m.ok) {
      // The change arrives, and the arrow is drawn.
      if (!signed) { state("accepted", "knock"); if (await late(950)) return; }
      signed = !signed; next++;
      admin.textContent = signed ? "Take it back" : "Be the admin";
      state("accepted");
    }
    $("moral").textContent = m.moral;
  };
  for (const b of buttons) b.addEventListener("click", () => { touched = true; $("moral").setAttribute("aria-live", "polite"); play(b.dataset.move); });
  // After the diagram is drawn the server tries once by itself. The rest is up to the visitor.
  if (!still.matches) setTimeout(() => { if (!touched && scrollY < innerHeight / 2) play("add"); }, 2900);
}

// What people use it for: five tabs over one piece of the dashboard. The
// switches are flipped here only; in the dashboard that is a signed change.
const uses = document.getElementById("uses");
if (uses) {
  const tabs = [...uses.querySelectorAll("[data-use]")], panels = [...uses.querySelectorAll(".use-panel")], app = uses.querySelector(".app");
  const pick = (i, user) => {
    const at = (i + tabs.length) % tabs.length;
    tabs.forEach((t, n) => { t.setAttribute("aria-selected", String(n === at)); t.tabIndex = n === at ? 0 : -1; });
    panels.forEach((p, n) => { p.hidden = n !== at; });
    app.dataset.at = panels[at].dataset.at;
    if (user) tabs[at].scrollIntoView({ block: "nearest", inline: "nearest", behavior: still.matches ? "auto" : "smooth" });
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => pick(i, true));
    t.addEventListener("keydown", (e) => {
      const to = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : null;
      if (to === null) return;
      e.preventDefault(); pick(to, true); tabs[(to + tabs.length) % tabs.length].focus();
    });
  });
  // On a phone the tabs run off the edge and a table is laid out line by
  // line: the tabs say when the last one is in view, and each cell is told
  // its column's name, which stands before it there.
  const strip = uses.querySelector(".use-tabs");
  const ended = () => strip.classList.toggle("end", strip.scrollLeft + strip.clientWidth >= strip.scrollWidth - 8);
  strip.addEventListener("scroll", ended, { passive: true });
  addEventListener("resize", ended, { passive: true });
  ended();
  for (const table of uses.querySelectorAll("table")) {
    const heads = [...table.querySelectorAll("thead th")].map((h) => h.textContent.trim());
    for (const row of table.querySelectorAll("tbody tr")) [...row.children].forEach((cell, i) => { if (heads[i] && !cell.querySelector(".switch, .dir")) cell.dataset.th = heads[i]; });
  }
  for (const s of uses.querySelectorAll(".switch")) s.addEventListener("click", () => {
    const on = s.getAttribute("aria-checked") !== "true";
    s.setAttribute("aria-checked", String(on));
    s.closest("tr").classList.toggle("off", !on);
  });
}

// The recordings. A narrow or tall screen gets the ones made at phone size.
const tour = document.querySelector(".tour");
if (tour) {
  const tabs = [...tour.querySelectorAll("[data-clip]")], screen = tour.querySelector(".screen"), video = screen.querySelector("video");
  const tall = matchMedia("(max-width: 760px), (max-aspect-ratio: 17/20)");
  let at = 0, shown = false, loaded = "";
  const bar = (t, k) => t.querySelector(".bar rect").setAttribute("width", `${(k * 100).toFixed(1)}%`);
  const file = (ext) => `/assets/tour/${tabs[at].dataset.clip}-${tall.matches ? "tall" : "wide"}.${ext}`;
  const hold = (on) => { screen.classList.toggle("held", on); video.controls = on; };
  const start = () => {
    if (!shown || document.hidden) return;
    if (loaded !== file("mp4")) { video.poster = file("webp"); video.src = loaded = file("mp4"); }
    if (still.matches) return hold(true);
    video.play().then(() => hold(false), () => hold(true));
  };
  const pick = (i, user) => {
    at = (i + tabs.length) % tabs.length;
    tabs.forEach((t, n) => { t.setAttribute("aria-selected", String(n === at)); bar(t, 0); });
    screen.setAttribute("aria-labelledby", tabs[at].id);
    video.width = tall.matches ? 780 : 1440; video.height = tall.matches ? 1440 : 900;
    video.poster = file("webp");
    if (user) tabs[at].scrollIntoView({ block: "nearest", inline: "nearest", behavior: still.matches ? "auto" : "smooth" });
    if (shown) start();
  };
  tabs.forEach((t, i) => t.addEventListener("click", () => pick(i, true)));
  tabs.forEach((t, i) => t.addEventListener("keydown", (e) => {
    const to = e.key === "ArrowDown" || e.key === "ArrowRight" ? i + 1 : e.key === "ArrowUp" || e.key === "ArrowLeft" ? i - 1 : null;
    if (to === null) return;
    e.preventDefault(); pick(to, true); tabs[at].focus();
  }));
  video.addEventListener("timeupdate", () => bar(tabs[at], video.duration ? video.currentTime / video.duration : 0));
  video.addEventListener("ended", () => { if (!still.matches) pick(at + 1); });
  screen.querySelector(".play").addEventListener("click", () => video.play().then(() => hold(false), () => { }));
  tall.addEventListener("change", () => pick(at));
  watch(screen, (on) => { shown = on; on ? start() : video.pause(); }, 0.25);
  document.addEventListener("visibilitychange", () => (document.hidden ? video.pause() : start()));
  // A link elsewhere on the page can ask for one recording.
  for (const a of document.querySelectorAll("[data-clip-link]")) a.addEventListener("click", () => { const i = tabs.findIndex((t) => t.dataset.clip === a.dataset.clipLink); if (i >= 0) pick(i); });
  video.controls = false;
  pick(0);
}

// How it works: four states of one picture, shown once in order.
const flow = document.getElementById("flow");
if (flow) {
  const steps = [...flow.querySelectorAll("[data-step]")];
  let timer = null, shown = false, touched = false;
  const show = (n, user) => {
    flow.dataset.step = n;
    for (const s of steps) s.toggleAttribute("aria-current", s.dataset.step === String(n));
    steps[n - 1].setAttribute("aria-current", "step");
    if (user) steps[n - 1].scrollIntoView({ block: "nearest", inline: "nearest", behavior: still.matches ? "auto" : "smooth" });
  };
  const cycle = () => {
    clearInterval(timer);
    if (!shown || touched || still.matches) return;
    timer = setInterval(() => { const n = Number(flow.dataset.step); n < steps.length ? show(n + 1) : clearInterval(timer); }, 3600);
  };
  for (const s of steps) s.addEventListener("click", () => { touched = true; clearInterval(timer); show(Number(s.dataset.step), true); });
  watch(flow.querySelector(".scene"), (on) => { shown = on; cycle(); }, 0.5);
}

// Signing in: one waiting device, as the dashboard shows it. The groups of
// the sign-in service are an offer, and the device joins the ones pressed.
const knock = document.getElementById("knock");
if (knock) {
  const chips = [...knock.querySelectorAll(".chip")], says = knock.querySelector(".knock-says"), go = knock.querySelector(".button");
  const list = (g) => (g.length > 1 ? g.slice(0, -1).join(", ") + " and " + g.at(-1) : g[0]);
  const tell = () => {
    const g = chips.filter((c) => c.getAttribute("aria-pressed") === "true").map((c) => c.textContent);
    if (!knock.dataset.in) says.textContent = g.length ? `It joins ${list(g)}.` : "It joins no groups.";
    else says.textContent = `ana-laptop is approved, and is ana@example.com's. It joined ${g.length ? list(g) : "no groups"}: what you signed, not what id.example.com said.`;
  };
  chips.forEach((c) => c.addEventListener("click", () => { c.setAttribute("aria-pressed", String(c.getAttribute("aria-pressed") !== "true")); tell(); }));
  go.addEventListener("click", () => {
    const done = !knock.dataset.in;
    if (done) knock.dataset.in = "1"; else { delete knock.dataset.in; chips.forEach((c) => c.setAttribute("aria-pressed", "false")); }
    chips.forEach((c) => { c.disabled = done; });
    go.textContent = done ? "Show it again" : "Approve";
    go.classList.toggle("main", !done);
    tell();
  });
}

// The dashboard, page by page: one picture at a time. Without this script
// they are all there, one below the other.
const shots = document.querySelector(".shots");
if (shots) {
  const tabs = [...shots.querySelectorAll("[role=tab]")], figs = [...shots.querySelectorAll("figure")];
  const show = (i) => { tabs.forEach((t, n) => { t.setAttribute("aria-selected", String(n === i)); t.tabIndex = n === i ? 0 : -1; }); figs.forEach((f, n) => { f.hidden = n !== i; }); };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => show(i));
    t.addEventListener("keydown", (e) => {
      const to = e.key === "ArrowRight" ? i + 1 : e.key === "ArrowLeft" ? i - 1 : -1;
      if (to < 0 || to >= tabs.length) return;
      e.preventDefault(); show(to); tabs[to].focus();
    });
  });
  show(0);
}

// What you get: on a phone the list under the pictures starts with its first
// eight lines, and a button shows the rest.
const list = document.querySelector("#features .schedule");
if (list && list.children.length > 10) {
  const all = document.createElement("button");
  all.type = "button";
  all.className = "button all";
  const set = (short) => {
    list.classList.toggle("short", short);
    all.textContent = short ? `Show all ${list.children.length}` : "Show fewer";
    all.setAttribute("aria-expanded", String(!short));
  };
  all.addEventListener("click", () => {
    const short = !list.classList.contains("short");
    set(short);
    if (short) list.scrollIntoView({ block: "start", behavior: still.matches ? "auto" : "smooth" });
  });
  set(true);
  list.after(all);
}

// The terminal: commands as they are typed, and what knock really prints.
const sessions = {
  create: [["$", "knock create -"], ["", "Created network \"home\" (100.80.0.0/16).\n\nYour admin key is in ~/.config/knock-knock/admin.json\n\nYour recovery kit is in ~/.config/knock-knock/recovery-kit.txt\nIt holds a second owner key, for the day this computer is lost or stolen.\nPrint it or move it to a USB stick, keep that somewhere safe, and delete the\nfile from this computer. Anyone who has it controls the network."],
    ["$", "knock dashboard"]],
  rules: [["$", "knock policy template office"], ["hint", "# An office with guests. Put each device in a group:\n#   staff     people's laptops and phones\n#   it        the laptops of the people who look after the rest\n#   servers   file and web servers\n#   printers\n#   guests    a visitor's or contractor's device"],
    ["", "allow @staff -> @servers: tcp/80, tcp/443, tcp/445, icmp   # web apps and files\nallow @staff, @guests -> @printers: tcp/631, tcp/9100      # printing\nallow @it -> @staff, @servers, @printers: tcp/22, tcp/3389, icmp   # administration\n"],
    ["hint", "# What must stay true, whatever is changed later."], ["good", "check not @guests -> @servers\ncheck not @guests -> @staff\ncheck not @printers -> @servers"]],
  signin: [["$", "knock sign-in set https://id.example.com 7c1e…"], ["", "People can now sign in with https://id.example.com when they add a device with 'knock link'.\nYou still approve each device. The email address you see is verified by this computer, not by the server.\n"],
    ["$", "knock pending"], ["", "NAME         CODE                  SIGNED IN AS      THEIR GROUPS THERE\nana-laptop   ZBHY-KJ3B-SSN6-UBNT   ana@example.com   family,staff,it\n"],
    ["hint", "The provider's groups put a device in nothing. To use them, name them yourself: knock approve <code> --groups <groups>\n"],
    ["$", "knock approve ZBHY-KJ3B-SSN6-UBNT --groups family"], ["good", "Approved ana-laptop (100.80.0.4)."]],
  share: [["$", "knock share nas tcp/22 --for 7d"], ["", "Send this link to the person you are sharing nas with. It is a secret and works once, until 28 Dec 20:15:\n"], ["hint", "knock://vpn.example.com:8443/invite/GorOsWOfB…\n"],
    ["", "On their device they run 'sudo knock join <link>' and 'sudo knock up'.\nIt can open tcp/22 on nas until 3 Jan 2027 20:15 and nothing else. Nothing here can open anything on it.\nIt does see the names and addresses of the devices in this network."]],
  doctor: [["$", "knock doctor nas"], ["", "laptop (100.80.0.2) on home\n"], ["good", "ok       Connected to the server vpn.example.com:8443."],
    ["poor", "PROBLEM  No rule lets laptop and nas open anything on each other, so they do not connect at all."], ["", "         An admin adds a rule on the dashboard under Rules, for example: allow laptop -> nas: tcp/22\n\n1 to look at, in this order."]],
};
const term = document.getElementById("term");
if (term) {
  const out = document.getElementById("term-out"), tabs = [...term.querySelectorAll("[data-run]")], body = term.querySelector(".term-body");
  let run = 0, shown = false, touched = false, at = 0;
  const line = (kind, text) => { const e = document.createElement(kind === "$" ? "b" : "span"); if (kind && kind !== "$") e.className = kind; e.textContent = text; out.append(e, "\n"); body.scrollTop = body.scrollHeight; return e; };
  const play = async (i) => {
    const mine = ++run, quick = still.matches;
    at = i;
    tabs.forEach((t, n) => t.setAttribute("aria-selected", String(n === i)));
    out.replaceChildren();
    const caret = document.createElement("span"); caret.className = "caret";
    for (const [kind, text] of sessions[tabs[i].dataset.run]) {
      if (kind !== "$") { for (const l of text.split("\n")) { if (mine !== run) return; line(kind, l); if (!quick) await wait(55); } continue; }
      const cmd = line("$", "$ ");
      if (quick) { cmd.textContent += text; continue; }
      cmd.after(caret);
      await wait(350);
      for (const ch of text) { if (mine !== run) return; cmd.textContent += ch; await wait(28 + Math.random() * 40); }
      await wait(380); caret.remove();
    }
    if (mine !== run) return;
    out.append(caret);
  };
  tabs.forEach((t, i) => t.addEventListener("click", () => { touched = true; play(i); }));
  watch(term, (on) => { const first = on && !shown && !touched; shown = on; if (first) play(at); else if (!on && !touched) run++; });
}

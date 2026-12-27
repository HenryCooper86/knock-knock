// Everything that moves on the page. Nothing here talks to a network: the
// demonstration, the diagram and the terminal play what is written below, and
// the recordings are files next to this one.
document.documentElement.classList.add("js");
const still = matchMedia("(prefers-reduced-motion: reduce)");
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
// watch calls fn with whether el is on screen, each time that changes.
const watch = (el, fn, part = 0.35) => new IntersectionObserver((es) => es.forEach((e) => fn(e.isIntersecting)), { threshold: part }).observe(el);

// The first screen: what each device answers to a server that was taken over.
const moves = {
  add: { what: "#14  Add device “visitor” at 100.64.0.9", sig: "signed by: nobody", ok: false, says: "refused: no signature",
    moral: "Refused three times. The server can send whatever it likes, but only an admin's signature makes a device." },
  move: { what: "#14  nas is now at 203.0.113.66", sig: "signed by: the server", ok: false, says: "refused: not nas's key",
    moral: "Refused. Each device signs where it can be reached, and WireGuard checks who answers there." },
  open: { what: "#14  allow * -> nas: any", sig: "signed by: the server", ok: false, says: "refused: not an admin",
    moral: "Refused. Rules are signed too, and every device enforces them itself, so there is no central switch to flip." },
  admin: { what: "#14  Add device “tablet” at 100.64.0.9", sig: "signed by: ana (owner) ✓", ok: true, says: "accepted",
    moral: "Accepted by all three. The same message, with a signature from a key that never left the admin's computer." },
};
const demo = document.getElementById("demo");
if (demo) {
  const entry = document.getElementById("entry"), moral = document.getElementById("moral");
  const houses = [...demo.querySelectorAll(".houses li")], buttons = [...demo.querySelectorAll("[data-move]")];
  const wires = demo.querySelector(".wires"), packets = [...demo.querySelectorAll("animateMotion")];
  let run = 0, auto = null, shown = false, touched = false;
  const play = (b) => {
    const m = moves[b.dataset.move], mine = ++run, quick = still.matches;
    for (const x of buttons) x.setAttribute("aria-pressed", String(x === b));
    entry.className = "entry";
    entry.querySelector(".what").textContent = m.what;
    entry.querySelector(".sig").textContent = m.sig;
    moral.textContent = "";
    wires.setAttribute("class", quick ? "wires" : "wires sent");
    if (!quick) for (const p of packets) { try { p.beginElement(); } catch { /* no SMIL: the doors still answer */ } }
    for (const h of houses) { h.className = "checking"; h.querySelector(".says").textContent = "checking"; }
    houses.forEach((h, i) => setTimeout(() => {
      if (mine !== run) return;
      h.className = m.ok ? "yes" : "no";
      h.querySelector(".says").textContent = m.says;
      if (i < houses.length - 1) return;
      entry.className = "entry " + (m.ok ? "yes" : "no");
      wires.setAttribute("class", "wires " + (m.ok ? "yes" : "no"));
      moral.textContent = m.moral;
    }, quick ? 0 : 800 + i * 320));
  };
  for (const b of buttons) b.addEventListener("click", () => { touched = true; clearInterval(auto); play(b); });
  // Until somebody picks one, it plays through them by itself.
  const cycle = () => {
    clearInterval(auto);
    if (!shown || touched || still.matches || document.hidden) return;
    let i = buttons.findIndex((b) => b.getAttribute("aria-pressed") === "true");
    auto = setInterval(() => play(buttons[i = (i + 1) % buttons.length]), 5200);
    if (i < 0) play(buttons[i = 0]);
  };
  watch(demo, (on) => { shown = on; cycle(); });
  document.addEventListener("visibilitychange", cycle);
}

// The recordings. A narrow or tall screen gets the ones made at phone size.
const tour = document.querySelector(".tour");
if (tour) {
  const tabs = [...tour.querySelectorAll("[data-clip]")], screen = tour.querySelector(".screen"), video = screen.querySelector("video");
  const tall = matchMedia("(max-width: 760px), (max-aspect-ratio: 17/20)");
  let at = 0, shown = false, loaded = "";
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
    tabs.forEach((t, n) => { t.setAttribute("aria-selected", String(n === at)); t.style.setProperty("--p", 0); });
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
  video.addEventListener("timeupdate", () => tabs[at].style.setProperty("--p", video.duration ? video.currentTime / video.duration : 0));
  video.addEventListener("ended", () => { if (!still.matches) pick(at + 1); });
  screen.querySelector(".play").addEventListener("click", () => video.play().then(() => hold(false), () => { }));
  tall.addEventListener("change", () => pick(at));
  watch(screen, (on) => { shown = on; on ? start() : video.pause(); }, 0.25);
  document.addEventListener("visibilitychange", () => (document.hidden ? video.pause() : start()));
  video.controls = false;
  pick(0);
}

// How it works: four states of one picture.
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
    timer = setInterval(() => show(Number(flow.dataset.step) % steps.length + 1), 3600);
  };
  for (const s of steps) s.addEventListener("click", () => { touched = true; clearInterval(timer); show(Number(s.dataset.step), true); });
  watch(flow.querySelector(".scene"), (on) => { shown = on; cycle(); }, 0.5);
}

// The terminal: commands as they are typed, and what knock really prints.
const sessions = {
  create: [["$", "knock create -"], ["", "Created network \"home\" (100.80.0.0/16).\n\nYour admin key is in ~/.config/knock-knock/admin.json\n\nYour recovery kit is in ~/.config/knock-knock/recovery-kit.txt\nIt holds a second owner key, for the day this computer is lost or stolen.\nPrint it or move it to a USB stick, keep that somewhere safe, and delete the\nfile from this computer. Anyone who has it controls the network."],
    ["$", "knock dashboard"]],
  rules: [["$", "knock policy template office"], ["hint", "# An office with guests. Put each device in a group:\n#   staff     people's laptops and phones\n#   it        the laptops of the people who look after the rest\n#   servers   file and web servers\n#   printers\n#   guests    a visitor's or contractor's device"],
    ["", "allow @staff -> @servers: tcp/80, tcp/443, tcp/445, icmp   # web apps and files\nallow @staff, @guests -> @printers: tcp/631, tcp/9100      # printing\nallow @it -> @staff, @servers, @printers: tcp/22, tcp/3389, icmp   # administration\n"],
    ["hint", "# What must stay true, whatever is changed later."], ["good", "check not @guests -> @servers\ncheck not @guests -> @staff\ncheck not @printers -> @servers"]],
  share: [["$", "knock share nas tcp/22 --for 7d"], ["", "Send this link to the person you are sharing nas with. It is a secret and works once, until 28 Dec 20:15:\n"], ["hint", "knock://vpn.example.com:8443/invite/GorOsWOfB…\n"],
    ["", "On their device they run 'sudo knock join <link>' and 'sudo knock up'.\nIt can open tcp/22 on nas until 3 Jan 2027 20:15 and nothing else. Nothing here can open anything on it.\nIt does see the names and addresses of the devices in this network."]],
  doctor: [["$", "knock doctor nas"], ["", "laptop (100.80.0.2) on home\n"], ["good", "ok       Connected to the server vpn.example.com:8443."],
    ["poor", "PROBLEM  No rule lets laptop and nas open anything on each other, so they do not connect at all."], ["", "         An admin opens a door on the dashboard under Rules, for example: allow laptop -> nas: tcp/22\n\n1 to look at, in this order."]],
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
    if (quick || touched) return;
    await wait(4200);
    if (mine === run && shown) play((i + 1) % tabs.length);
  };
  tabs.forEach((t, i) => t.addEventListener("click", () => { touched = true; play(i); }));
  watch(term, (on) => { const first = on && !shown && !touched; shown = on; if (first) play(at); else if (!on && !touched) run++; });
}

// Things that come in as they are reached, a few at a time.
const seen = new IntersectionObserver((es) => {
  let n = 0;
  for (const e of es) if (e.isIntersecting) { e.target.style.setProperty("--d", n++); e.target.classList.add("in"); seen.unobserve(e.target); }
}, { threshold: 0.15, rootMargin: "0px 0px -6% 0px" });
for (const e of document.querySelectorAll("[data-reveal], .tally")) seen.observe(e);
// The small animations in "What you get" run only while they can be seen.
for (const t of document.querySelectorAll("[data-live]")) watch(t, (on) => t.classList.toggle("live", on), 0.2);

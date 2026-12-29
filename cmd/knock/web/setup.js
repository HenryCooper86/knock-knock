// What used to need a terminal: starting a network, taking one over,
// changing the servers, locking the admin key and connecting this computer.
// A secret for any of these is typed into a window that the operating system
// shows. This page never receives one and never sends one.
export function makeSetup(t) {
  const { h, icon, api, say, ask, sure, next, run, actions, cancel, problem, form, field, choose, steps, lede, command, card, panel, cols, help, head, table, copy, short, plural, ago, when, groups, refresh } = t;
  const st = () => t.state();
  const windowNote = (what) => h("p", { className: "fact yes" }, icon("lock"), h("span", {}, `A knock window opens and asks for ${what}. It belongs to your computer, not to this page, so no browser ever holds what you type there. Look behind the browser if you do not see it.`));
  // wait shows that the window is open, for as long as it is.
  async function windowed(button, label, path, body) {
    const was = button.textContent;
    button.disabled = true;
    button.textContent = label;
    button.classList.add("waits");
    try {
      return await api(path, body);
    } finally {
      button.disabled = false;
      button.textContent = was;
      button.classList.remove("waits");
    }
  }
  const fail = (e) => {
    const place = t.dialog().open && t.dialog().querySelector(".alarm");
    if (place) place.textContent = e.message;
    else say(e.message, true);
  };

  // --- A computer that manages nothing yet ----------------------------------

  function createDialog(name = "home") {
    const made = (v) => next(`The network ${v.name} exists`,
      lede("This computer holds the key that signs every change to it. Nothing and nobody else can add a device or change a rule."),
      h("dl", { className: "facts wide" }, h("dt", {}, "Your admin key"), h("dd", {}, h("code", {}, v.key_file), h("small", {}, "Back this file up somewhere safe and offline.")),
        v.kit && [h("dt", {}, "Your recovery kit"), h("dd", {}, h("code", {}, v.kit), h("small", {}, "A second owner key, for the day this computer is lost. Print it or move it to a USB stick, then delete the file here."))]),
      actions(h("button", { className: "main", onclick: () => { t.dialog().close(); location.hash = "overview"; } }, "Go to the network")));
    const go = async (v, b) => {
      try {
        const got = await windowed(b, "Waiting for the claim link", "network-create", { name: v.name.trim(), range: v.range.trim() });
        await refresh(true);
        made(got);
      } catch (e) { fail(e); }
    };
    ask("Start a new network", lede("A network needs one small server that is always on and that devices can reach from anywhere. It passes messages along. It cannot read traffic, add a device or change a rule: that takes the key this computer is about to make."),
      steps([["Start the server", "On a Linux machine with a public address, with TCP and UDP port 8443 open. A small cloud server will do. Put its own name or address in the command.", command("sudo knock-server --advertise vpn.example.com:8443")],
        ["Copy the claim link it prints", "It is a secret until it is used: whoever uses it first owns the network."],
        ["Name the network and create it", null, form("create", go,
          h("div", { className: "row top" }, field("Name", "name", { required: true, value: name, pattern: "[a-z0-9\\-]{1,63}", autocomplete: "off" }, "Devices are reachable as device.name.internal"),
            field("Addresses", "range", { placeholder: "100.80.0.0/16", autocomplete: "off" }, "Leave empty unless it clashes with a network you use.")),
          windowNote("the claim link"), st().problem && h("p", { className: "banner warn" }, st().problem), problem(),
          actions(h("button", { className: "main" }, "Create the network"), cancel()))]]));
    t.dialog().classList.add("wide");
  }

  function takeOverDialog() {
    const go = async (b) => {
      try {
        const v = await windowed(b, "Waiting for the kit's key", "network-recover", {});
        await refresh(true);
        next(`This computer now manages ${v.network}`, lede(`It signs as ${v.me}, the key from the kit.`),
          v.others.length > 0 && h("p", { className: "banner warn" }, `If the old admin computer may be in someone else's hands, remove its key now: ${v.others.join(", ")}. From then on no device accepts anything it signs.`),
          h("p", {}, "The kit is now a key in daily use. Make a new one to keep, under Admins."),
          actions(h("button", { className: "main", onclick: () => { t.dialog().close(); location.hash = "admins"; } }, "Go to admins")));
      } catch (e) { fail(e); }
    };
    ask("Take over with a recovery kit", lede("For when the computer that managed the network is lost, broken or stolen. The kit is the page you printed, or the file you moved to a USB stick, when the network was made."),
      windowNote("the long line at the end of the kit"), problem(),
      actions(h("button", { className: "main", type: "button", onclick: (e) => go(e.target) }, "Take over"), cancel()));
  }

  function adminDialog() {
    ask("Help manage a network", lede("An admin signs changes with a key of their own. Yours is made here and its secret half never leaves this computer. It can do nothing until an owner of the network adds it."),
      form("become", (v, b) => run(b, "admin-new", { link: v.link }, "Your key is made. Pass it to an owner."),
        field("The network's join link", "link", { required: true, className: "code", autocomplete: "off", placeholder: "knock://…" }, "An owner finds it under Settings in their dashboard. It is not a secret."),
        problem(), actions(h("button", { className: "main" }, "Make my key"), cancel())));
  }

  const CHOICES = [
    ["plus", "Start a new network", "You have, or can rent, one small server that is always on. This computer becomes the network's admin.", () => createDialog(st().network || "home")],
    ["computer", "Connect this computer", "Someone gave you a link to their network. This computer becomes a device on it.", () => { location.hash = "here"; }],
    ["admins", "Help manage a network", "An owner wants you as an admin. This makes the key they add.", adminDialog],
    ["kit", "Take over with a recovery kit", "The computer that managed the network is gone, and you have its kit.", takeOverDialog],
    ["canvas", "Draw a network first", "Plan devices, groups and rules on a canvas. Nothing is built until you say so.", () => { location.hash = "canvas"; }],
  ];

  function startView() {
    const s = st();
    if (s.unknown) {
      return [head("Waiting for an owner", "This computer has an admin key. The network does not know it yet."),
        cols([card("Pass this key to an owner of the network",
          h("code", { className: "secret" }, s.unknown), actions(copy(s.unknown, "Copy the key")),
          steps([["Send them the key", "It is the public half, so it may travel by chat or email."],
            ["Check it with them by voice or in person", "A chat program could swap it on the way. Read the first and last few characters to each other."],
            ["They add it under Admins in their dashboard", "This page notices by itself and opens the network."]])),
        card("Changed your mind?", h("p", {}, "The key is put aside, and this computer can start something else."),
          actions(h("button", { type: "button", onclick: () => sure("Put this key aside?", "Put it aside", "remove", (b) => run(b, "admin-forget", {}, "The key was put aside."), h("p", {}, "The file is kept under another name next to where it was. If an owner adds the key later, it will not work from this page.")) }, "Start over")))],
        help("Why a key of your own", "Each admin signs with their own key, so the network's history says who changed what.", "An owner can limit what your key may do, or take it away, without touching anyone else's."))];
    }
    return [head("Start here", "This computer does not manage a network yet. Choose what you want to do; every step happens in this window."),
      s.problem && h("p", { className: "banner warn" }, s.problem),
      h("div", { className: "starts" }, CHOICES.map(([ic, title, text, act], i) => h("button", { type: "button", className: "startrow", onclick: act },
        h("span", { className: "ic" }, icon(ic)), h("span", {}, h("strong", {}, title), h("small", {}, text)), h("span", { className: "go", "aria-hidden": "true" }, i < 2 ? "Begin" : "Open")))),
      h("p", { className: "quiet" }, "Everything here is also a command, for those who prefer a terminal: run ", h("code", {}, "knock help"), ".")];
  }

  // --- A locked admin key ----------------------------------------------------

  function lockedView(message) {
    const go = async (b) => {
      try { await windowed(b, "Waiting for the passphrase", "unlock", {}); await refresh(true); } catch (e) { if (!e.locked) say(e.message, true); else b.nextElementSibling.textContent = "That was not the passphrase, or the window was closed."; }
    };
    return [h("div", { className: "empty locked" }, icon("lock"), h("h3", {}, "The admin key is locked"),
      h("p", {}, "It needs its passphrase before this page can show or change anything. knock asks for it in a window of its own, so the page never sees it."),
      actions(h("button", { className: "main", type: "button", onclick: (e) => go(e.target) }, "Unlock"), h("span", { className: "quiet", role: "status" }, message === "that is not the passphrase" ? "That was not the passphrase." : "")))];
  }

  // --- Servers ---------------------------------------------------------------

  function addServerDialog() {
    const go = async (b) => {
      try {
        const v = await windowed(b, "Waiting for the claim link", "server-add", {});
        t.dialog().close();
        await refresh(true);
        say(`Added ${v.addr}. It gets a copy of the network from the others now.`);
      } catch (e) { fail(e); }
    };
    ask("Add a server", lede("More servers let the network survive the loss of one. Each new one gets a complete copy from the others."),
      steps([["Start knock-server on another machine", "Somewhere else than the ones you have: another provider or another building.", command("sudo knock-server --advertise vpn2.example.com:8443")],
        ["Copy the claim link it prints", "It is a secret until it is used."],
        ["Add it", null, [windowNote("the claim link"),
          st().servers.length === 1 && h("p", { className: "banner note" }, "Update knock on every device first. A device with a version from before there could be several servers stops getting changes, such as removals."),
          problem(), actions(h("button", { className: "main", type: "button", onclick: (e) => go(e.target) }, "Add the server"), cancel())]]]));
    t.dialog().classList.add("wide");
  }
  const removeServer = (s) => sure(`Remove ${s.addr}?`, "Remove the server", "remove", (b) => run(b, "server-remove", { addr: s.addr }, `Removed ${s.addr}. Keep it running, if it still does, until this list no longer shows it.`),
    h("p", {}, "Devices stop using it. The other servers carry on with the same history."), h("p", {}, "Delete its data if you want to add it again later."));
  const serverActs = (s) => (st().me.founding && st().servers.length > 1 && !s.state.startsWith("removed") ? h("button", { className: "small remove", onclick: () => removeServer(s) }, "Remove") : "");
  const serverCard = () => (st().me.founding
    ? card("Add or replace a server", h("p", {}, "To replace one that failed, remove it and add a new one. Do them one at a time, and wait until the list above has settled in between."), actions(t.add("Add a server", addServerDialog)))
    : card("Add or replace a server", h("p", { className: "quiet" }, "Only an admin key from the day the network was created can change the servers, because servers check that list before they have anything else to go by.")));

  // --- Settings ---------------------------------------------------------------

  // Signing in by a code is weaker than signing in on the device, and older
  // devices cannot read the setting. The dashboard says what it means, and
  // the change is made only once exactly that is confirmed.
  function signInSend(body, button, id) {
    return run(button, "sign-in", { ...body, confirmed: id }, (res) => {
      if (!res.confirm) return "People can now sign in. Make new join links: links from before do not offer it.";
      sure("Let people sign in by a code?", "Turn it on", "main", (b) => signInSend(body, b, res.confirm.id),
        res.confirm.means.map((m) => h("p", {}, m)), (res.confirm.notes ?? []).map((n) => h("p", { className: "banner warn" }, n)));
      return "";
    });
  }
  function signInDialog() {
    const address = field("Pocket ID's address", "issuer", { required: true, type: "url", placeholder: "https://id.example.com", autocomplete: "off" }, "Where people open it in a browser.");
    const client = field("Client ID", "client", { required: true, autocomplete: "off", className: "code" }, "Pocket ID shows it once knock-knock is added there.");
    const secret = field("Client secret, if the provider asks for one", "secret", { autocomplete: "off", className: "code" }, "Every device can read it, so it protects nothing. Some providers want one all the same.");
    const pocket = h("div", { className: "provider" },
      h("p", {}, "Pocket ID is a small sign-in service that you run yourself. People sign in with a passkey: a fingerprint, a face or a security key, and no password."),
      steps([["Add knock-knock to Pocket ID", "As an admin there, add an OIDC client and name it knock-knock. Make it a public client: it then has no secret to keep."],
        ["Give it this callback URL", "Signing in returns to the device that asked, on a port it chooses, and Pocket ID accepts any port for this address.", h("div", { className: "command value" }, h("code", {}, "http://127.0.0.1/callback"), copy("http://127.0.0.1/callback"))],
        ["Decide about codes there", "Pocket ID lets someone sign in for a device by a code typed on another one, unless the client says no. Turn off \u201cAllow device code sign-in\u201d on the client, unless you also tick the box below. What Pocket ID allows is what counts: the box below only tells devices to offer it."],
        ["Copy its client ID to here", "Then, in Pocket ID, see that each person's email address is verified: without that their sign-in does not count here."]]));
    // One form for every provider: what differs is what it is called and asked.
    const kind = (e) => {
      const own = e.target.value === "pocket";
      pocket.hidden = !own;
      secret.hidden = own;
      address.firstChild.textContent = own ? "Pocket ID's address" : "Provider address";
      address.querySelector("input").placeholder = own ? "https://id.example.com" : "https://accounts.google.com";
      address.querySelector("small").textContent = own ? "Where people open it in a browser." : "Where the provider publishes its sign-in details.";
      client.querySelector("small").textContent = own ? "Pocket ID shows it once knock-knock is added there." : "The provider gives you one when you register knock with it as a desktop program.";
    };
    secret.hidden = true;
    ask("Let people sign in", lede("A new device then shows you who signed in for it, by a verified email address, instead of only a code. You still approve each device yourself."),
      form("signin", (v, b) => signInSend({ issuer: v.issuer, client_id: v.client, client_secret: v.kind === "pocket" ? "" : v.secret, by_code: v.by_code === "on" }, b),
        choose("Sign in with", "kind", [["pocket", "Pocket ID, which you run yourself"], ["other", "Google, Microsoft or another OpenID Connect provider"]], "pocket", "", { onchange: kind }),
        pocket, address, client, secret,
        h("label", { className: "check" }, h("input", { type: "checkbox", name: "by_code" }), h("span", {}, "Also let people sign in on another device, by a code that the new one shows")),
        h("p", { className: "quiet" }, "That is for devices without a browser, and it is weaker. You are shown what it means before it is turned on. If the provider tells its groups, you see a person's groups when you let their device in."),
        problem(), actions(h("button", { className: "main" }, "Turn on signing in"), cancel())));
  }
  const signInCard = () => card("Signing in",
    st().sign_in ? h("p", {}, "People sign in with ", h("strong", {}, new URL(st().sign_in).host), " when they add a device, and you see their verified email address before you let it in.", st().sign_in_by_code && " They can also sign in on another device, by a code that the new one shows.")
      : h("p", {}, "Off. New devices show a code that you type here. With Pocket ID, which you run yourself, or another OpenID Connect provider such as Google or Microsoft, you approve a verified email address instead."),
    actions(st().sign_in ? h("button", { type: "button", onclick: () => sure("Turn signing in off?", "Turn it off", "remove", (b) => run(b, "sign-in", { issuer: "" }, "Signing in is off. New devices show a code."), h("p", {}, "New devices show a code again. Devices that are already in keep their owner.")) }, "Turn it off")
      : h("button", { type: "button", onclick: signInDialog }, "Set it up")),
    h("p", { className: "quiet" }, "After changing this, make new join links. Signing in never lets a device in by itself: you still approve each one."));

  // keyActs are the buttons that give this computer's admin key a passphrase.
  function keyActs() {
    const lock = async (b, on) => {
      try {
        await windowed(b, "Waiting for the passphrase", "key-lock", { lock: on });
        t.dialog().close();
        await refresh(true);
        say(on ? "The admin key now needs its passphrase. Copies of the file made before now are not protected." : "The admin key no longer needs a passphrase. Anyone who can read its file has the key.");
      } catch (e) { fail(e); }
    };
    if (st().kit.locked) {
      return h("button", { type: "button", onclick: () => { ask("Take the passphrase off?", h("p", {}, "Anyone who can read the key's file, or a backup of it, then has the key."), windowNote("the passphrase once more"), problem(), actions(h("button", { type: "button", className: "remove", onclick: (e) => lock(e.target, false) }, "Take it off"), cancel())); } }, "Take the passphrase off");
    }
    return h("button", { type: "button", onclick: () => { ask("Give the admin key a passphrase", lede("A copy of the key's file, such as a backup or a stolen disk, is then not a copy of the key."),
      h("p", {}, "Use at least 10 characters; several words are easier to type than symbols. There is no way to get it back if you forget it, so keep a recovery kit."), windowNote("the new passphrase, twice"), problem(),
      actions(h("button", { type: "button", className: "main", onclick: (e) => lock(e.target, true) }, "Choose a passphrase"), cancel())); } }, "Give it a passphrase");
  }

  // programCard is about the dashboard itself: how to open it, and how to stop it.
  const programCard = () => (st().shortcut || st().stops) && card("This program",
    st().shortcut && [h("p", {}, "A shortcut opens this dashboard with a double-click, so that nobody has to type a command again."),
      actions(h("button", { type: "button", onclick: (e) => run(e.target, "shortcut", {}, (v) => `The shortcut is at ${v.file}`) }, "Make a shortcut"))],
    st().stops && [h("p", {}, "The dashboard runs for as long as its program does. One that a shortcut started stops by itself ten minutes after this page is closed."),
      actions(h("button", { type: "button", onclick: () => sure("Stop the dashboard?", "Stop it", "remove", async (b) => { b.disabled = true; try { await api("quit"); } catch { /* it has stopped */ } t.dialog().close(); document.body.classList.add("stopped"); say("The dashboard has stopped. You can close this page."); }, h("p", {}, "The network keeps running. Only this page stops, until you open knock again.")) }, "Stop the dashboard"))]);

  // --- This computer as a device ---------------------------------------------

  let here = null, hereAsked = 0, looking = "", hereTimer;
  const hereBox = h("div", { className: "herebox" });
  async function hereRefresh() {
    const n = ++hereAsked;
    try {
      const got = await api("here", { device: looking });
      if (n !== hereAsked) return;
      const was = JSON.stringify(here);
      here = got;
      if (was !== JSON.stringify(here) && !hereBox.contains(document.activeElement?.matches?.("input, select") ? document.activeElement : null)) drawHere();
    } catch (e) {
      if (n === hereAsked && !here) hereBox.replaceChildren(h("p", { className: "banner bad" }, e.message));
    }
    clearTimeout(hereTimer);
    if (t.section() === "here") hereTimer = setTimeout(hereRefresh, here?.trying.busy ? 1200 : 5000);
  }
  const optionFields = () => [h("h3", {}, "What this computer does for others"),
    h("div", { className: "checks" },
      here.forward && h("label", { className: "check" }, h("input", { type: "checkbox", name: "router", checked: here.options.router }), h("span", {}, "Pass traffic on to a network behind it, such as an office or a printer")),
      here.forward && h("label", { className: "check" }, h("input", { type: "checkbox", name: "exit_node", checked: here.options.exit_node }), h("span", {}, "Carry other devices' internet traffic, as an exit")),
      h("label", { className: "check" }, h("input", { type: "checkbox", name: "relay", checked: here.options.relay }), h("span", {}, "Carry for devices that cannot reach each other directly, as a relay"))),
    h("p", { className: "quiet" }, "Each of these takes an admin as well: ticking one is how this computer agrees to it."),
    here.forward && choose("Send this computer's internet traffic through", "use_exit", [["", "Nothing: straight to the internet"], ...(st().routes ?? []).filter((r) => r.exit).map((r) => [r.name, `${r.name}, on ${r.via}`]), ...(here.options.use_exit && !(st().routes ?? []).some((r) => r.name === here.options.use_exit) ? [[here.options.use_exit, here.options.use_exit]] : [])], here.options.use_exit)];
  const optionsOf = (form) => ({ ...(here.forward ? { router: form.elements.router.checked, exit_node: form.elements.exit_node.checked, use_exit: form.elements.use_exit.value } : { router: false, exit_node: false, use_exit: "" }), relay: form.elements.relay.checked, port: here.options.port });
  // The answer comes at once; what happens next shows as the page looks again.
  const asking = () => { setTimeout(hereRefresh, 200); return "Your computer is asking for the administrator's password."; };
  const rootNote = (why = "add a network connection, and to start with the computer from now on") => h("p", { className: "fact yes" }, icon("lock"), h("span", {}, `Your computer asks for its administrator password in a window of its own. knock needs it to ${why}.`));

  // --- Events to a log system -------------------------------------------------
  // This computer sends what it verified or saw itself. A key for a log system
  // is typed into a knock window and kept by the administrator's side of this
  // computer; the page learns where events go and how that is going, no more.

  const LOGS = [
    ["datadog", "activity", "Datadog", "The logs intake of your Datadog site, with an API key."],
    ["elastic", "search", "Elastic", "An index or a data stream in Elasticsearch, with an API key."],
    ["wazuh", "always", "Wazuh", "A syslog input that Wazuh reads, with each event as JSON."],
    ["http", "globe", "Any HTTP endpoint", "A POST of JSON to an address of yours, signed if you like."],
    ["syslog", "servers", "Any syslog collector", "Over TLS, TCP or UDP, with each event as JSON."],
    ["file", "storage", "A file on this computer", "One event a line, for a log agent that is here already."],
  ];
  const SENDS = [
    ["change", "Changes", "every signed change to devices, rules, groups, admins and networks"],
    ["refused", "Refused", "connections that this computer refused"],
    ["alarm", "Alarms", "signs that a server hides or forges something, and this computer expiring"],
    ["device", "Devices", "other devices connecting to this one and leaving"],
  ];
  const ADDRESS = {
    elastic: ["Address of Elasticsearch", "https://es.example.com:9200", "Where its API answers."],
    wazuh: ["Address of the syslog input", "udp://10.0.0.5:514", "The Wazuh manager's syslog input, or a relay that a Wazuh agent reads. Start with udp://, tcp:// or tls://. Over UDP nothing can say whether an event arrived."],
    http: ["Address", "https://example.com/knock-events", "It gets a POST with a list of events as JSON, and answers 200. Status shows only its host, in case the rest holds a token."],
    syslog: ["Address of the collector", "tls://logs.example.com:6514", "Start with tls://, tcp:// or udp://. Over UDP nothing can say whether an event arrived."],
    file: ["Path of the file", "/var/log/knock-events.json", "knock adds a line for each event. A program that rotates logs may move the file away."],
  };
  const tick = (name, text, checked = false) => h("label", { className: "check" }, h("input", { type: "checkbox", name, checked }), h("span", {}, text));

  function logsDialog() {
    ask("Where should the events go?", lede("This computer sends what it checked or saw itself: each signed change after it verified the signature, connections it refused, and signs that a server is hiding something. No server is asked, so none can leave something out."),
      h("div", { className: "choices" }, LOGS.map(([kind, ic, title, text]) => h("button", { type: "button", className: "choice", onclick: () => logsForm(kind) }, icon(ic), h("strong", {}, title), h("span", {}, text)))),
      actions(cancel()));
    t.dialog().classList.add("wide");
  }

  function logsForm(kind) {
    const title = LOGS.find((l) => l[0] === kind)[2];
    const taken = new Set((here.status?.streams ?? []).map((d) => d.name));
    let name = kind;
    for (let i = 2; taken.has(name); i++) name = `${kind}-${i}`;
    const go = async (v, b) => {
      const f = b.form;
      const body = { kind, name: v.name.trim(), send: SENDS.map(([k]) => k).filter((k) => f.elements["send-" + k].checked), history: f.elements.history.checked };
      if (!body.send.length) { fail(new Error("Choose at least one thing to send.")); return; }
      if (kind === "datadog") body.site = v.site;
      else body.url = v.url.trim();
      if (kind === "elastic") body.index = v.index.trim();
      if (kind === "http") { body.auth = f.elements.auth.checked; body.sign = f.elements.sign.checked; }
      if (f.elements.plain) body.plain = f.elements.plain.checked;
      try {
        await windowed(b, kind === "datadog" || kind === "elastic" || body.auth || body.sign ? "Waiting for the key" : "Adding", "logs-add", body);
        t.dialog().close();
        say(asking());
      } catch (e) { fail(e); }
    };
    ask(`Send events to ${title.replace(/^A /, "a ").replace(/^Any /, "an ").replace("an syslog", "a syslog")}`, form("logsadd", go,
      kind === "datadog" ? choose("Datadog site", "site", here.sites.map((x) => [x, x]), here.sites[0], "It is in the address of your Datadog pages: app.datadoghq.eu is the site datadoghq.eu.")
        : field(ADDRESS[kind][0], "url", { required: true, placeholder: ADDRESS[kind][1], className: "code" }, ADDRESS[kind][2]),
      kind === "elastic" && field("Index or data stream", "index", { placeholder: "logs-knock-default", className: "code" }, "Leave empty for the data stream logs-knock-default."),
      kind === "http" && h("div", { className: "checks" }, tick("auth", "It wants a token in the Authorization header"), tick("sign", "Sign each request with a secret that the endpoint also has, so that it can tell the request is from here")),
      h("h3", {}, "What to send"),
      h("div", { className: "checks" }, SENDS.map(([k, word, about]) => tick("send-" + k, [h("strong", {}, word), ": ", about], true)),
        tick("history", "Also every change made so far, not only what happens from now on")),
      h("div", { className: "row top" }, field("Name", "name", { required: true, value: name, pattern: "[a-z0-9]([a-z0-9\\-]{0,30}[a-z0-9])?" }, "What this destination is called on this computer.")),
      kind !== "datadog" && kind !== "file" && h("details", {}, h("summary", {}, "Sending without encryption"),
        h("p", { className: "quiet" }, "To this computer or its own network it is allowed. Anywhere else, events and keys would cross the internet readable, and knock refuses unless you say so."),
        tick("plain", "Allow it for this destination")),
      (kind === "datadog" || kind === "elastic") && windowNote("the API key"),
      kind === "http" && h("p", { className: "fact yes" }, icon("lock"), h("span", {}, "A token or a signing secret is asked for in a knock window, not on this page.")),
      h("p", { className: "fact yes" }, icon("ok"), h("span", {}, "A test event is sent first. If the other side refuses it or cannot be reached, nothing is added and this page says why.")),
      rootNote("change where this computer sends its events"), problem(),
      actions(h("button", { className: "main" }, "Send a test and add it"), h("button", { type: "button", onclick: logsDialog }, "Back"))));
  }

  function logsCard(x) {
    const list = x.streams ?? [];
    const state = (d) => [d.error ? h("span", { className: "state bad" }, "Not arriving") : d.last_ok ? h("span", { className: "state on" }, `${d.sent} sent`) : h("span", { className: "state" }, "Nothing to send yet"),
      d.error ? h("small", {}, d.error) : d.last_ok && h("small", {}, "The last, ", ago(d.last_ok)),
      d.waiting > 0 && h("small", {}, `${d.waiting} waiting`), d.dropped > 0 && h("small", {}, `${d.dropped} lost while it did not answer`),
      d.skipped > 0 && h("small", {}, `${d.skipped} skipped, because it refuses them: ${d.refusal ?? ""}`)];
    return h("section", { className: "card flush" },
      h("div", { className: "cardhead" }, h("h2", {}, "Events to a log system"), h("button", { type: "button", onclick: logsDialog }, icon("plus"), "Add a destination")),
      x.stream_problem && h("p", { className: "banner bad" }, "Nothing is sent, because the settings cannot be used: ", x.stream_problem),
      list.length ? table(["Name", "Goes to", "Sends", "State", ""], list.map((d) => [h("strong", {}, d.name),
        [{ http: "HTTP endpoint", syslog: "Syslog", file: "File" }[d.kind] ?? LOGS.find((l) => l[0] === d.kind)?.[2] ?? d.kind, h("small", { className: "num" }, d.to)],
        d.send?.length ? h("span", { className: "chips" }, SENDS.filter(([k]) => d.send.includes(k)).map(([, word]) => h("span", { className: "chip" }, word.toLowerCase()))) : "Everything",
        state(d),
        h("button", { type: "button", className: "remove", onclick: () => sure(`Stop sending to ${d.name}?`, "Stop sending", "remove", (b) => run(b, "logs-remove", { name: d.name }, asking),
          h("p", {}, "Events that wait to be sent there are dropped. What has arrived stays where it is."), rootNote("change where this computer sends its events")) }, "Remove")]), "logs")
        : h("p", { className: "quiet pad" }, "This computer sends its events nowhere yet. It can send them to Datadog, Elastic, Wazuh, a syslog collector, an HTTP endpoint or a file: every signed change it verified, what it refused, and signs that a server hides something."));
  }

  function drawHere() {
    const s = st(), admin = !s.planning;
    const out = [];
    const tr = here.trying;
    if (tr.busy) {
      out.push(card(here.running ? "Changing this computer" : "Connecting this computer", tr.code
        ? [h("p", {}, "This computer is waiting for an admin of the network to let it in. Tell them this code; they enter it in their dashboard."), h("code", { className: "bigcode" }, tr.code), h("p", { className: "quiet" }, "It waits for 15 minutes.")]
        : [h("p", { className: "waiting" }, h("span", { className: "pulse", "aria-hidden": "true" }), "Waiting for the administrator's password. The window may be behind this one.")]));
    } else if (tr.problem) out.push(h("p", { className: "banner bad", role: "alert" }, "That did not work: ", tr.problem));

    if (here.running && here.status) {
      const x = here.status;
      const path = (p) => (!p.connected ? "–" : p.path === "direct" ? `Direct, ${p.rtt_ms ? p.rtt_ms.toFixed(1) + " ms" : "measuring"}` : p.path === "through" ? `Through ${p.through}${p.rtt_ms ? ", " + p.rtt_ms.toFixed(1) + " ms" : ""}` : p.path === "relay" ? "Through a server" : "–");
      const bad = here.findings.filter((f) => !f.ok);
      out.push(card([icon("computer"), `${x.name}, on ${x.network}`],
        h("dl", { className: "facts wide" }, h("dt", {}, "Address"), h("dd", {}, h("span", { className: "num" }, x.ip)),
          h("dt", {}, "Server"), h("dd", {}, x.connected ? ["Connected to ", h("span", { className: "num" }, x.server)] : h("span", { className: "state bad" }, "Not connected", x.server_error ? ": " + x.server_error : "")),
          x.expires && [h("dt", {}, "Expires"), h("dd", {}, when(x.expires), h("small", {}, "Unless an admin renews it."))],
          x.exit && [h("dt", {}, "Internet through"), h("dd", {}, `${x.exit.name}, on ${x.exit.via}`, x.exit.problem && h("small", {}, x.exit.problem))],
          x.relay?.signed && [h("dt", {}, "Relay"), h("dd", {}, x.relay.on ? `Carries for devices that cannot reach each other directly: ${plural(x.relay.devices ?? 0, "device")} in the last half minute.`
            : h("span", { className: "state wait" }, "An admin made this computer a relay, and it has not agreed"), !x.relay.on && h("small", {}, "Tick it under How it runs, below, and save."))],
          x.relay?.others?.length > 0 && [h("dt", {}, "Relays it can use"), h("dd", {}, x.relay.others.map((o) => `${o.name} (${o.reached ? (o.rtt_ms ? o.rtt_ms.toFixed(1) + " ms" : "reached") : "not reached"})`).join(", "),
            h("small", {}, "For devices it cannot reach directly."))],
          h("dt", {}, "Starts with the computer"), h("dd", {}, here.service ? "Yes" : "No. It runs until the terminal that started it is closed."))),
      h("section", { className: "card flush" }, h("div", { className: "cardhead" }, h("h2", {}, bad.length ? `${plural(bad.length, "thing")} to look at` : "Nothing is wrong, as far as knock can tell"),
        h("label", { className: "inline" }, "Look at", h("select", { "aria-label": "Look at one device", onchange: (e) => { looking = e.target.value; hereRefresh(); } }, h("option", { value: "" }, "every device"), x.peers.map((p) => h("option", { value: p.name, selected: p.name === looking }, p.name))))),
        h("ul", { className: "held finds" }, here.findings.map((f) => h("li", { className: f.ok ? "yes" : "no" }, icon(f.ok ? "ok" : "bad"), h("span", {}, f.text, f.do && h("small", {}, f.do)))))),
      h("section", { className: "card flush" }, h("h2", {}, "The other devices, as this one sees them"),
        x.peers.length ? table(["Device", "Address", "State", "Path", "It may open here", "This may open there"], x.peers.map((p) => [h("strong", {}, p.name), h("span", { className: "num" }, p.ip), h("span", { className: "state " + (p.connected ? "on" : "off") }, p.connected ? "Connected" : "Not connected"), path(p), p.in, p.out]))
          : h("p", { className: "quiet pad" }, "No other device yet.")),
      logsCard(x));
      if (here.service) {
        out.push(card("How it runs", form("hererun", (v, b) => run(b, "here-run", { run: true, options: optionsOf(b.form) }, asking), optionFields(), rootNote(), problem(),
          actions(h("button", {}, "Save and restart"), h("button", { type: "button", className: "remove", onclick: () => sure("Disconnect this computer?", "Disconnect", "remove", (b) => run(b, "here-run", { run: false, options: {} }, asking),
            h("p", {}, "knock stops, and no longer starts with the computer. This computer stays a member of the network and can be connected again."), rootNote()) }, "Disconnect")))));
      }
    } else if (!tr.busy) {
      const connect = (title) => card(title, lede(admin ? `Make this computer a device on ${s.network}. It lets itself in with a link that works once and for ten minutes.` : "Make this computer a device on someone's network. You need the link their admin gave you."),
        form("hereconnect", (v, b) => run(b, "here-connect", { name: v.name.trim(), groups: admin ? groups(v.groups ?? "") : [], options: optionsOf(b.form) }, asking),
          h("div", { className: "row top" }, field("Name of this computer", "name", { required: true, value: here.name, pattern: "[a-z0-9\\-]{1,63}", autocomplete: "off" }, "Other devices reach it by this name."),
            admin && field("Groups", "groups", { placeholder: "none", list: "groupnames", autocomplete: "off" }, "A rule for a group applies to every device in it.")),
          admin && h("datalist", { id: "groupnames" }, t.groupNames().map((g) => h("option", { value: g }))),
          optionFields(), !admin && h("p", { className: "fact yes" }, icon("lock"), h("span", {}, "A knock window asks for the link first. An invite link is a secret until it is used, so it does not go through this page.")),
          rootNote(), problem(), actions(h("button", { className: "main" }, "Connect this computer"))));
      if (here.joined) {
        out.push(card("knock is not running on this computer", here.problem ? h("p", { className: "banner warn" }, here.problem) : h("p", {}, "knock was set up on this computer before, and nothing keeps it connected."),
          form("hererun", (v, b) => run(b, "here-run", { run: true, options: optionsOf(b.form) }, asking), optionFields(), rootNote(), problem(),
            actions(h("button", { className: "main" }, here.service ? "Start it again" : "Connect, and stay connected")))));
        // Whether joining ever finished is known only to the administrator's side
        // of this computer, so the way in with a link stays within reach.
        if (!here.service) out.push(h("section", { className: "card" }, h("details", {}, h("summary", {}, "Join with a link instead"),
          lede("For a computer that began to join and never finished, or that Connect says has not joined."), connect(null))));
      } else out.push(connect("Connect this computer"));
    }
    hereBox.replaceChildren(...out.flat(4).filter(Boolean));
  }

  function hereView() {
    if (here) drawHere();
    else hereBox.replaceChildren(h("p", { className: "quiet" }, "Looking at this computer…"));
    hereRefresh();
    return [head("This computer", "As a device on the network: whether it is connected, what it reaches, and what stands in the way."),
      cols(hereBox, help("What happens here", "A device on the network runs knock all the time. Connecting installs it as a service of your computer, which starts with it.",
        "That takes the administrator's password, once. Your computer asks for it itself; knock never sees it.",
        "Other computers do the same from their own knock: they open it, choose Connect this computer, and paste the link you sent them.")),
      // Before there is a network there is no Settings page, and the program must still be stoppable.
      st().planning && programCard()];
  }

  // How this computer reaches another device, once "This computer" has been looked at.
  const pathTo = (name) => {
    const p = here?.running && here.status?.peers.find((x) => x.name === name);
    return p && p.connected ? (p.path === "direct" ? `Direct${p.rtt_ms ? ", " + p.rtt_ms.toFixed(1) + " ms" : ""}` : p.path === "through" ? `Through ${p.through}` : p.path === "relay" ? "Through a server" : null) : null;
  };
  return { startView, hereView, lockedView, createDialog, serverCard, serverActs, signInCard, keyActs, programCard, pathTo };
}

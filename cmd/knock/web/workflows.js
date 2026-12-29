// Workflows: when something happens that this computer verified or saw
// itself, tell somebody, and prepare a change for an admin to sign. A
// workflow is built by dragging blocks into place. It cannot change the
// network: what it prepares waits here until an admin signs it, or does not.
// What is secret about a channel is typed into a window of this computer and
// never reaches this page.
export function makeWorkflows(t) {
  const { h, icon, api, say, ask, sure, run, actions, cancel, problem, form, field, lede, cols, help, head, table, changes, plural, ago, when, showGroups, removeDialog } = t;
  const st = () => t.state();
  const box = h("div", { className: "flowbox" });
  let data = null, asked = 0, timer, after = null;
  // What was signed from here is done with before this computer hears of it.
  const signed = new Set();
  const prepared = () => (data?.prepared ?? []).filter((p) => !signed.has(p.id) && (st()?.devices ?? []).some((d) => d.name === p.device));
  // The workflow in the builder: { was, flow, dirty }. It outlives a look at another page.
  let editing = null;

  const trigger = (event) => data.triggers.find((x) => x.event === event);
  const fieldOf = (k) => data.fields.find((x) => x.key === k);
  const changeOf = (k) => data.changes.find((x) => x.key === k);
  const NAME = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;
  const lower = (s) => s.slice(0, 1).toLowerCase() + s.slice(1);
  const KINDS = { slack: ["chat", "A chat"], web: ["webhook", "A web address"], email: ["invites", "Email"] };

  // --- In words ---------------------------------------------------------------

  const whenWords = (f) => (!f.on ? "nothing yet" : f.on.event === "expires_soon" ? `a device expires within ${plural(f.on.days || 7, "day")}` : lower(trigger(f.on.event)?.words ?? f.on.event));
  const condWords = (k) => `${k.op === "is_not" ? fieldOf(k.field)?.not : fieldOf(k.field)?.words} ${k.value || "…"}`;
  const prepWords = (s, device = "the device") => ({ remove: `remove ${device}`, renew: `let ${device} stay for ${plural(s.days || 90, "more day")}`,
    add_group: `put ${device} in the group ${s.group || "…"}`, remove_group: `take ${device} out of the group ${s.group || "…"}` }[s.change] ?? s.change);
  const stepWords = (s) => (s.kind === "tell" ? `tell ${s.channel || "…"}` : `prepare “${prepWords(s)}” for an admin to sign`);
  const sentence = (f) => (!f.on && !f.do.length ? "Nothing yet. Start with a block for “When”." : `When ${whenWords(f)}${f.if.length ? ", and " + f.if.map(condWords).join(" and ") : ""}: ${f.do.length ? f.do.map(stepWords).join(", then ") : "nothing yet"}.${
    f.every ? ` At most once every ${plural(f.every, "minute")}.` : ""}`);
  const draftText = (d) => { const s = prepWords(d, d.device); return s.slice(0, 1).toUpperCase() + s.slice(1); };

  // --- Keeping up -------------------------------------------------------------

  async function look() {
    const n = ++asked;
    try {
      const got = await api("workflows");
      if (n !== asked) return;
      const was = data;
      data = got;
      // What the administrator's side was asked to do is over.
      if (after && !got.trying.busy) { const done = after; after = null; done(got.trying); }
      if (JSON.stringify(was) !== JSON.stringify(got)) {
        if (!editing) draw();
        else if (JSON.stringify(was?.channels) !== JSON.stringify(got.channels) || was?.trying.busy !== got.trying.busy) drawBuilder();
        if ((was?.prepared.length ?? 0) !== got.prepared.length) t.render();
      }
    } catch (e) {
      if (n === asked && !data) box.replaceChildren(h("p", { className: "banner bad" }, e.message));
    }
    clearTimeout(timer);
    timer = setTimeout(look, t.section() !== "workflows" ? 30000 : data?.trying.busy ? 1200 : 5000);
  }
  const fail = (e) => {
    const place = t.dialog().open ? t.dialog().querySelector(".alarm") : box.querySelector(".reading > .alarm");
    if (place) place.textContent = e.message;
    else say(e.message, true);
  };
  // elevated asks the administrator's side of this computer to do something.
  // The answer comes when the password window is over, as the page looks again.
  async function elevated(b, label, path, body, done) {
    const was = b.textContent;
    b.disabled = true;
    if (label) { b.textContent = label; b.classList.add("waits"); }
    try {
      await api(path, body);
      if (t.dialog().open) t.dialog().close();
      after = (tr) => {
        if (tr.problem) say("That did not work: " + tr.problem, true);
        else if (tr.declined) say("Nothing was changed: the password window was closed.");
        else say(done() ?? "");
      };
      await look();
    } catch (e) {
      fail(e);
    } finally {
      b.disabled = false;
      if (label) { b.textContent = was; b.classList.remove("waits"); }
    }
  }
  const rootNote = () => h("p", { className: "fact yes" }, icon("lock"), h("span", {}, "Your computer asks for its administrator password in a window of its own. Workflows are settings of this computer, kept where only its administrator can change them."));

  // --- The list ---------------------------------------------------------------

  const EXAMPLES = [
    ["devices", "Tell me when a device joins", "Every device an admin lets in, or that comes with an invite.", { name: "new-devices", on: { event: "device_added" }, do: [{ kind: "tell" }] }],
    ["always", "Renew before it expires", "A week ahead: a message, and a renewal ready for you to sign.", { name: "renew-in-time", on: { event: "expires_soon", days: 7 }, do: [{ kind: "tell" }, { kind: "prepare", change: "renew", days: 90 }] }],
    ["lock", "Quarantine a device that tries what it may not", "A device tries a connection no rule allows: hear of it, with its quarantine ready to sign.", { name: "quarantine", on: { event: "refused" }, every: 10, do: [{ kind: "tell" }, { kind: "prepare", change: "add_group", group: "quarantine" }] }],
    ["bell", "Alarm when a server misbehaves", "This computer was shown another history than a peer, or is kept behind.", { name: "server-alarm", on: { event: "alarm" }, do: [{ kind: "tell" }] }],
    ["rules", "Tell me when access changes", "Rules, groups, or a network behind a device.", { name: "access-changes", on: { event: "access_changed" }, do: [{ kind: "tell" }] }],
  ];

  function draw() {
    const d = data, out = [head("Workflows", "When something happens, tell somebody and get a change ready. A workflow never changes the network itself: what it prepares waits for an admin to sign.",
      d.running && h("button", { type: "button", className: "main", onclick: () => edit() }, icon("plus"), "New workflow"))];
    const tr = d.trying;
    if (tr.busy) out.push(h("section", { className: "card" }, h("p", { className: "waiting" }, h("span", { className: "pulse", "aria-hidden": "true" }), "Waiting for the administrator's password. The window may be behind this one.")));
    else if (tr.problem && d.running) out.push(h("p", { className: "banner bad", role: "alert" }, "That did not work: ", tr.problem));

    if (!d.running) {
      out.push(cols(h("section", { className: "card" }, h("h2", {}, d.joined ? "knock is not running on this computer" : "This computer is not on the network yet"),
        h("p", {}, "Workflows run on a device, not on a server: this computer checks every signed change itself and acts on what it verified. So it has to be a device of the network, and connected."),
        actions(h("a", { className: "button main", href: "#here" }, icon("computer"), d.joined ? "Start it under This computer" : "Connect this computer"))), about()));
      return box.replaceChildren(...out.flat(4).filter(Boolean));
    }
    if (d.problem) out.push(h("p", { className: "banner bad" }, "No workflow runs, because the settings cannot be used: ", d.problem));

    const main = [];
    if (prepared().length) main.push(h("section", { className: "card flush attn" }, h("div", { className: "cardhead" }, h("h2", {}, icon("sign"), "Prepared for you to sign")),
      h("p", { className: "quiet pad" }, "Workflows prepared these. Nothing has changed: each happens only when an admin signs it."),
      h("ul", { className: "prepared" }, prepared().map((p) => h("li", {},
        h("div", {}, h("strong", {}, draftText(p)), h("small", {}, "Because: ", p.why), h("small", {}, "Prepared by ", h("b", {}, p.flow), ", ", ago(p.made))),
        actions(h("button", { type: "button", className: "main small", onclick: () => review(p) }, "Review and sign"),
          h("button", { type: "button", className: "small", onclick: (e) => dismiss(e.currentTarget, p) }, "Dismiss")))))));

    const stat = (f, s) => (f.off ? h("span", { className: "state off" }, "Off")
      : s?.error ? [h("span", { className: "state bad" }, "Not arriving"), h("small", {}, s.error)]
        : s?.waiting ? h("span", { className: "state wait" }, `${plural(s.waiting, "message")} on the way`)
          : s?.runs ? [h("span", { className: "state on" }, `Ran ${plural(s.runs, "time")}`), h("small", {}, "The last, ", ago(s.last), s.held ? `; ${s.held} held back` : "", s.dropped ? `; ${plural(s.dropped, "message")} dropped` : "")]
            : h("span", { className: "state" }, "Waiting for it to happen"));
    main.push(h("section", { className: "card flush" }, h("div", { className: "cardhead" }, h("h2", {}, "Workflows"), h("small", {}, `On ${d.device}`)),
      d.flows.length ? table(["Name", "When", "Then", "State", "On", ""], d.flows.map((f, i) => [
        h("button", { type: "button", className: "link name", onclick: () => edit(f) }, h("strong", {}, f.name)),
        [h("span", { className: "flowchip on" }, icon("zap"), whenWords({ ...f, if: [] }).replace(/^./, (c) => c.toUpperCase())),
          (f.if ?? []).map((k) => h("span", { className: "flowchip if" }, icon("funnel"), condWords(k).replace(/^./, (c) => c.toUpperCase()))),
          f.every > 0 && h("small", {}, `At most once every ${plural(f.every, "minute")}`)],
        h("span", { className: "flowsteps" }, f.do.map((s) => h("span", { className: "flowchip do" }, icon(s.kind === "tell" ? "send" : "sign"), s.kind === "tell" ? `Tell ${s.channel}` : prepWords(s).replace(/^./, (c) => c.toUpperCase())))),
        stat(f, d.status[i]),
        h("button", { className: "switch", role: "switch", "aria-checked": String(!f.off), "aria-label": `${f.name} is ${f.off ? "off" : "on"}. Turn it ${f.off ? "on" : "off"}.`, title: f.off ? "Off. Turn it on" : "On. Turn it off",
          onclick: (e) => turn(e.currentTarget, f) }, h("span", {})),
        h("span", { className: "rowacts" }, h("button", { type: "button", className: "small", title: "Run it once with a made-up event", onclick: (e) => tryOut(e.currentTarget, f) }, icon("play"), "Try"),
          h("button", { type: "button", className: "small", onclick: () => edit(f) }, icon("edit"), "Edit"),
          h("button", { type: "button", className: "small remove", "aria-label": `Remove ${f.name}`, title: "Remove", onclick: () => removeFlow(f) }, icon("trash")))]), "flows")
        : h("div", { className: "empty flat" }, icon("workflows"), h("h3", {}, "No workflow yet"),
          h("p", {}, d.channels.length ? "Build one by dragging blocks into place, or start from an example below." : "First add a channel: somewhere a workflow can tell. Then build one, or start from an example."),
          actions(d.channels.length ? h("button", { type: "button", className: "main", onclick: () => edit() }, icon("plus"), "New workflow") : h("button", { type: "button", className: "main", onclick: channelDialog }, icon("plus"), "Add a channel")))));

    main.push(h("section", { className: "card flush" }, h("div", { className: "cardhead" }, h("h2", {}, "Channels"), h("button", { type: "button", onclick: channelDialog }, icon("plus"), "Add a channel")),
      d.channels.length ? table(["Name", "Kind", "Leads to", ""], d.channels.map((c) => [h("strong", {}, c.name), [icon(KINDS[c.kind]?.[0] ?? "send"), " ", KINDS[c.kind]?.[1] ?? c.kind], h("span", { className: "num" }, c.where.replace(/^a chat at /, "")),
        h("span", { className: "rowacts" }, h("button", { type: "button", className: "small", onclick: (e) => elevated(e.currentTarget, "Asking", "workflow-do", { what: "channel-test", name: c.name }, () => `A test message went to ${c.name}.`) }, icon("send"), "Send a test"),
          h("button", { type: "button", className: "small remove", onclick: () => removeChannel(c) }, "Remove"))]), "channels")
        : h("p", { className: "quiet pad" }, "A channel is somewhere a workflow can tell: a chat such as Slack, a web address of yours, or a mailbox. Its address and password stay on this computer, with its administrator.")));

    main.push(h("section", { className: "card" }, h("h2", {}, "Start from an example"),
      h("div", { className: "choices" }, EXAMPLES.map(([ic, title, text, f]) => h("button", { type: "button", className: "choice", onclick: () => edit(f, true) }, icon(ic), h("strong", {}, title), h("span", {}, text))))));
    out.push(main, about());
    box.replaceChildren(...out.flat(4).filter(Boolean));
  }
  const about = () => help("What a workflow can do",
    "It watches what this computer checked or saw itself: signed changes, refused connections, devices coming and going, and signs that a server hides something.",
    "It can tell a channel, and it can prepare a change for one device. It holds no admin key, so it cannot sign: you review what it prepared, and sign or dismiss it.",
    "It runs on this computer and not on a server. A server that was taken over can neither start a workflow, nor stop one, nor learn where its messages go.");

  function turn(b, f) {
    const flows = data.flows.map((x) => (x.name === f.name ? { ...x, off: !x.off } : x));
    elevated(b, "", "workflows-save", { flows }, () => `${f.name} is ${f.off ? "on" : "off"}.`);
  }
  function tryOut(b, f) {
    elevated(b, "Asking", "workflow-do", { what: "test", name: f.name }, () => `${f.name} ran once with a made-up event. ${f.do.some((s) => s.kind === "tell") ? "Look where it tells: the message says that it is a test." : "A trial run prepares nothing."}`);
  }
  function removeFlow(f) {
    sure(`Remove the workflow ${f.name}?`, "Remove it", "remove", (b) => elevated(b, "Asking", "workflows-save", { flows: data.flows.filter((x) => x.name !== f.name) }, () => `Removed ${f.name}.`),
      h("p", {}, "It stops at once. What it prepared and nobody signed stays in the list until you dismiss it."), rootNote());
  }
  function removeChannel(c) {
    const users = data.flows.filter((f) => f.do.some((s) => s.kind === "tell" && s.channel === c.name));
    if (users.length) return ask(`${c.name} is in use`, h("p", {}, `${users.map((f) => f.name).join(", ")} ${users.length === 1 ? "tells" : "tell"} this channel. Change or remove ${users.length === 1 ? "that workflow" : "those workflows"} first.`), actions(cancel("Close")));
    sure(`Forget the channel ${c.name}?`, "Forget it", "remove", (b) => elevated(b, "Asking", "workflow-do", { what: "channel-remove", name: c.name }, () => `${c.name} is gone.`),
      h("p", {}, "Its address and password are deleted from this computer."), rootNote());
  }

  // --- What a workflow prepared ----------------------------------------------

  async function dismiss(b, p) {
    b.disabled = true;
    try { await api("prepared-dismiss", { id: p.id }); say(`Dismissed: ${lower(draftText(p))}. Nothing was changed.`); await look(); } catch (e) { say(e.message, true); b.disabled = false; }
  }
  async function review(p) {
    const d = st().devices.find((x) => x.name === p.device);
    if (!d) return ask(`${p.device} is not on the network`, h("p", {}, "It was removed since this was prepared, so there is nothing left to sign."), actions(h("button", { className: "main", onclick: (e) => { t.dialog().close(); dismiss(e.currentTarget, p); } }, "Dismiss it"), cancel("Close")));
    const why = [h("p", { className: "fact" }, icon("workflows"), h("span", {}, "The workflow ", h("strong", {}, p.flow), " prepared this ", ago(p.made), ", because: ", p.why)),
      h("p", { className: "quiet" }, "Signing is yours to do. It uses the admin key on this computer, as if you had made the change by hand.")];
    if (p.change === "remove") { removeDialog(d); return t.dialog().querySelector(".body").prepend(...why); }
    if (p.change === "renew") return sure(`Let ${d.name} stay for ${plural(p.days, "more day")}?`, "Sign this change", "main", (b) => run(b, "expiry", { id: d.id, when: p.days + "d" }, () => { signed.add(p.id); return `${d.name} stays for ${plural(p.days, "more day")}.`; }),
      why, h("dl", { className: "facts wide" }, h("dt", {}, "Expires now"), h("dd", {}, d.expires ? when(d.expires) : "never"), h("dt", {}, "Would expire"), h("dd", {}, when(Date.now() + p.days * 86400e3))));
    const groups = p.change === "add_group" ? [...new Set([...(d.groups ?? []), p.group])] : (d.groups ?? []).filter((g) => g !== p.group);
    let v;
    try { v = await api("groups-check", { id: d.id, groups }); } catch (e) { return say(e.message, true); }
    if (v.broken.length) return ask(`${d.name} cannot go there`, why, h("p", { className: "banner bad" }, "It would break a promise in the rules:"),
      h("ul", {}, v.broken.map((c) => h("li", {}, c.why, " ", h("code", {}, c.text)))), h("p", {}, "Change the rule or the promise first, or dismiss what was prepared."), actions(cancel("Close")));
    sure(`${draftText(p)}?`, "Sign this change", "main", (b) => run(b, "groups", { id: d.id, groups, confirmed: v.id }, () => { signed.add(p.id); return `${d.name} is in ${showGroups(groups)}.`; }),
      why, h("h3", {}, "What it changes"), changes(v.changes));
    t.dialog().classList.add("wide");
  }

  // --- Channels ---------------------------------------------------------------

  const tick = (name, text) => h("label", { className: "check" }, h("input", { type: "checkbox", name }), h("span", {}, text));
  function channelDialog() {
    ask("Where should workflows tell?", lede("A channel is a place for messages. Its address and password are kept on this computer, where only its administrator reads them; a workflow names the channel and no more."),
      h("div", { className: "choices" }, data.kinds.map((k) => h("button", { type: "button", className: "choice", onclick: () => channelForm(k) }, icon(KINDS[k.key][0]), h("strong", {}, k.words), h("span", {}, "It needs ", k.about, ".")))),
      actions(cancel()));
    t.dialog().classList.add("wide");
  }
  function channelForm(k) {
    const taken = new Set(data.channels.map((c) => c.name)), kind = k.key;
    let name = kind === "slack" ? "chat" : kind;
    for (let i = 2; taken.has(name); i++) name = `${kind === "slack" ? "chat" : kind}-${i}`;
    const go = (v, b) => {
      const f = b.form, body = { kind, name: v.name.trim() };
      if (kind === "web") { body.auth = f.elements.auth.checked; body.sign = f.elements.sign.checked; }
      if (kind === "email") Object.assign(body, { server: v.server.trim(), from: v.from.trim(), user: v.user.trim(), to: v.to.split(/[\s,;]+/).filter(Boolean) });
      if (f.elements.plain) body.plain = f.elements.plain.checked;
      elevated(b, kind === "email" && !body.user ? "Adding" : "Waiting for the window", "channel-add", body, () => `Workflows can now tell ${body.name}. A test message went there.`);
    };
    const windowNote = (what) => h("p", { className: "fact yes" }, icon("lock"), h("span", {}, `A knock window opens and asks for ${what}. It belongs to your computer, not to this page, so no browser ever holds what you type there. Look behind the browser if you do not see it.`));
    ask({ slack: "Add a chat", web: "Add a web address", email: "Add a mailbox" }[kind], form("channeladd", go,
      kind === "email" && [h("div", { className: "row top" }, field("Mail server", "server", { required: true, placeholder: "smtp://mail.example.com:587", className: "code" }, "smtp:// for a server that upgrades to encryption, smtps:// for one that starts with it."),
        field("Account", "user", { placeholder: "none" }, "If the server wants a sign-in. Its password is asked for in a knock window.")),
      h("div", { className: "row top" }, field("From", "from", { required: true, type: "email", placeholder: "knock@example.com" }), field("To", "to", { required: true, placeholder: "you@example.com, team@example.com" }, "One address or several, with commas."))],
      kind === "web" && h("div", { className: "checks" }, tick("auth", "It wants a token in the Authorization header"), tick("sign", "Sign each request with a secret that the address also has, so that it can tell the request is from here")),
      h("div", { className: "row top" }, field("Name", "name", { required: true, value: name, pattern: "[a-z0-9]([a-z0-9\\-]{0,30}[a-z0-9])?" }, "What workflows call it. Lower-case letters, digits and hyphens.")),
      h("details", {}, h("summary", {}, "Sending without encryption"),
        h("p", { className: "quiet" }, "To this computer or its own network it is allowed. Anywhere else, messages and passwords would cross the internet readable, and knock refuses unless you say so."),
        tick("plain", "Allow it for this channel")),
      kind === "slack" && windowNote("the incoming webhook's address. Whoever has that address can post to the chat, so it is treated as a password"),
      kind === "web" && windowNote("the address, which may hold a token, and for the token or secret if you ticked one"),
      kind === "email" && h("p", { className: "fact yes" }, icon("lock"), h("span", {}, "If you name an account, a knock window asks for its password. It does not go through this page.")),
      h("p", { className: "fact yes" }, icon("ok"), h("span", {}, "A test message is sent first. If it does not arrive, nothing is added and this page says why.")),
      rootNote(), problem(),
      actions(h("button", { className: "main" }, "Send a test and add it"), h("button", { type: "button", onclick: channelDialog }, "Back"))));
  }

  // --- The builder ------------------------------------------------------------
  // Three places in a row: what starts it, what narrows it, what it does. A
  // block is dragged from the left into its place, dragged within a place to
  // reorder, dragged onto what starts it to replace that, and dragged back to
  // remove. Every block also has buttons that do the same without dragging.

  function edit(f, example = false) {
    const names = new Set(data.flows.map((x) => x.name));
    const flow = { name: "", on: null, if: [], do: [], every: 0, off: false, ...structuredClone(f ?? {}) };
    flow.if ??= [];
    flow.every ||= 0;
    if (flow.on) flow.on.days ||= flow.on.event === "expires_soon" ? 7 : 0;
    flow.do = flow.do.map((s) => ({ kind: s.kind, channel: s.channel ?? data.channels[0]?.name ?? "", text: s.text ?? "", change: s.change ?? "", days: s.days || 90, group: s.group ?? "" }));
    if (example) for (let i = 2, base = flow.name; names.has(flow.name); i++) flow.name = `${base}-${i}`;
    editing = { was: f && !example ? f.name : null, flow, dirty: example, title: f && !example ? `Edit ${f.name}` : "New workflow" };
    drawBuilder();
    box.querySelector(example || f ? "button.save" : "input[name=name]")?.focus();
  }
  function leave() {
    const go = () => { editing = null; draw(); };
    if (!editing.dirty) return go();
    sure("Leave without saving?", "Leave", "remove", () => { t.dialog().close(); go(); }, h("p", {}, "What you built here is not saved yet."));
  }

  const SPOT = { on: ["zap", "When", "What starts it. One block."], if: ["funnel", "Only if", "Every one of these must be true. Leave it empty for always."], do: ["send", "Then", "What it does, from top to bottom. What it prepares waits for an admin to sign."] };
  // What a block needs before it can be used with what starts the workflow.
  const needsDevice = (zone, item) => (zone === "if" && (item.field === "device" || item.field === "group")) || (zone === "do" && item.kind === "prepare");
  const named = () => !!(editing.flow.on && trigger(editing.flow.on.event)?.device);
  const full = (zone) => (zone === "if" && editing.flow.if.length >= data.max_conds) || (zone === "do" && editing.flow.do.length >= data.max_steps);

  function spares() {
    const first = data.channels[0]?.name ?? "";
    return [
      ["on", data.triggers.map((x) => ({ icon: "zap", title: x.words, about: x.about, device: x.device, make: () => ({ event: x.event, days: x.event === "expires_soon" ? 7 : 0 }) }))],
      ["if", data.fields.map((x) => ({ icon: "funnel", title: x.words.replace(/^./, (c) => c.toUpperCase()) + " …", about: x.about, make: () => ({ field: x.key, op: "is", value: "" }) }))],
      ["do", [{ icon: "send", title: "Tell a channel", about: "Send a message to a chat, a web address or a mailbox.", make: () => ({ kind: "tell", channel: first, text: "", change: "", days: 90, group: "" }) },
        ...data.changes.map((x) => ({ icon: "sign", title: "Prepare: " + lower(x.words), about: x.about + " Nothing happens until then.", make: () => ({ kind: "prepare", channel: "", text: "", change: x.key, days: 90, group: "" }) }))]],
    ];
  }

  function problems() {
    const f = editing.flow, out = [];
    if (!NAME.test(f.name)) out.push(f.name ? "The name takes lower-case letters, digits and hyphens, such as new-devices." : "Give the workflow a name, such as new-devices.");
    else if (f.name !== editing.was && data.flows.some((x) => x.name === f.name)) out.push(`Another workflow is called ${f.name} already.`);
    if (!f.on) out.push("Drag what starts it into “When”.");
    if (!f.do.length) out.push("It does nothing yet: drag something into “Then”.");
    if (f.on && !named()) {
      if (f.if.some((k) => needsDevice("if", k))) out.push(`“${trigger(f.on.event).words}” names no device, so a condition cannot ask about one. Remove that condition, or choose another start.`);
      if (f.do.some((s) => needsDevice("do", s))) out.push(`“${trigger(f.on.event).words}” names no device, so there is no change to prepare for one. Remove that step, or choose another start.`);
    }
    if (f.if.some((k) => !k.value.trim())) out.push("A condition has nothing to compare with yet.");
    for (const s of f.do) {
      if (s.kind === "tell" && !s.channel) out.push(data.channels.length ? "Choose the channel to tell." : "There is no channel to tell yet. Add one first.");
      if (s.kind === "prepare" && s.change.endsWith("group") && !NAME.test(s.group)) out.push("Name the group: lower-case letters, digits and hyphens.");
    }
    return [...new Set(out)];
  }
  // What goes to this computer: only what each block uses.
  function clean(f) {
    return { name: f.name, on: f.on.event === "expires_soon" ? { event: f.on.event, days: Number(f.on.days) || 7 } : { event: f.on.event },
      if: f.if.map((k) => ({ field: k.field, op: k.op, value: k.value.trim() })),
      do: f.do.map((s) => (s.kind === "tell" ? { kind: "tell", channel: s.channel, ...(s.text.trim() && { text: s.text }) }
        : { kind: "prepare", change: s.change, ...(s.change === "renew" && { days: Number(s.days) || 90 }), ...(s.change.endsWith("group") && { group: s.group }) })),
      ...(f.off && { off: true }), ...(Number(f.every) > 0 && { every: Number(f.every) }) };
  }
  function save(b) {
    const p = problems();
    if (p.length) return fail(new Error(p[0]));
    const f = clean(editing.flow), was = editing.was;
    const flows = was ? data.flows.map((x) => (x.name === was ? f : x)) : [...data.flows, f];
    elevated(b, "Waiting for the password", "workflows-save", { flows }, () => { editing = null; draw(); return `Saved the workflow ${f.name}. It acts on what happens from now on.`; });
  }

  // What is being dragged: { from: "spare" | "lane", zone, make | index }.
  let drag = null, landAt = -1, refocus = null;
  const land = h("div", { className: "landing", "aria-hidden": "true" });
  const maker = () => box.querySelector(".maker");
  function endDrag() {
    drag = null;
    landAt = -1;
    land.remove();
    maker()?.classList.remove("dragging", "moving", "drag-on", "drag-if", "drag-do");
    for (const e of box.querySelectorAll(".over, .lifted, .bin")) e.classList.remove("over", "lifted", "bin");
  }
  function startDrag(e, d, label, block) {
    drag = d;
    e.dataTransfer.effectAllowed = d.from === "spare" ? "copy" : "move";
    e.dataTransfer.setData("text/plain", label);
    if (d.from === "lane") e.dataTransfer.setDragImage(block, 18, 18);
    // The browser takes its picture of the block first.
    setTimeout(() => {
      if (!drag) return;
      maker()?.classList.add("dragging", "drag-" + d.zone);
      if (d.from === "lane") { maker()?.classList.add("moving"); block.classList.add("lifted"); }
    });
  }
  const changed = () => { editing.dirty = true; };
  // put makes the change a drop or a button asks for, and draws it.
  function put(zone, item, at) {
    const f = editing.flow;
    if (zone === "on") f.on = item;
    else if (!full(zone)) f[zone].splice(at < 0 ? f[zone].length : at, 0, item);
    else return say(`A workflow has up to ${zone === "if" ? plural(data.max_conds, "condition") : plural(data.max_steps, "step")}.`, true);
    changed();
    drawBuilder();
  }
  function move(zone, from, to) {
    const list = editing.flow[zone];
    if (to < 0 || to >= list.length || to === from) return;
    list.splice(to, 0, list.splice(from, 1)[0]);
    changed();
    drawBuilder();
  }
  function take(zone, i) {
    if (zone === "on") editing.flow.on = null;
    else editing.flow[zone].splice(i, 1);
    changed();
    drawBuilder();
  }

  function drawBuilder() {
    const f = editing.flow, scrolled = box.querySelector(".shelf")?.scrollTop ?? 0;
    const reads = h("p", { className: "reads", "aria-live": "polite" });
    const todo = h("ul", { className: "todo-flow" });
    // touch follows what was typed without drawing the blocks again.
    const touch = () => {
      reads.textContent = sentence(f);
      const p = problems();
      todo.replaceChildren(...p.map((x) => h("li", {}, icon("info"), x)));
      box.querySelector(".reading > .alarm")?.replaceChildren();
    };
    const set = (obj, key, num) => (e) => { obj[key] = num ? Number(e.target.value) || 0 : e.target.value; changed(); touch(); };
    const list = (id, values) => h("datalist", { id }, values.map((v) => h("option", { value: v })));
    const tools = (zone, i, n, label) => h("span", { className: "blocktools" },
      zone !== "on" && h("button", { type: "button", className: "small", disabled: i === 0, "aria-label": `Move “${label}” up`, title: "Move up", onclick: () => { refocus = [zone, i - 1, 0]; move(zone, i, i - 1); } }, icon("up")),
      zone !== "on" && h("button", { type: "button", className: "small", disabled: i === n - 1, "aria-label": `Move “${label}” down`, title: "Move down", onclick: () => { refocus = [zone, i + 1, 1]; move(zone, i, i + 1); } }, icon("down")),
      h("button", { type: "button", className: "small remove", "aria-label": `Remove “${label}”`, title: "Remove", onclick: () => take(zone, i) }, icon("close")));
    const block = (zone, i, n, ic, label, wrong, ...body) => {
      const b = h("div", { className: `block ${zone}${wrong ? " wrong" : ""}` },
        h("span", { className: "grip", draggable: true, title: zone === "on" ? "Drag back to the blocks to remove" : "Drag to move, or back to the blocks to remove",
          ondragstart: (e) => startDrag(e, { from: "lane", zone, index: i }, label, b), ondragend: endDrag }, icon("grip")),
        h("div", { className: "what" }, h("strong", {}, icon(ic), label), body, wrong && h("small", { className: "alarm" }, wrong)), tools(zone, i, n, label));
      return b;
    };
    const noDevice = () => f.on && !named() && `“${trigger(f.on.event).words}” names no device, so this cannot be used with it.`;

    const on = f.on && block("on", 0, 1, "zap", trigger(f.on.event)?.words ?? f.on.event, "",
      h("small", {}, trigger(f.on.event)?.about),
      f.on.event === "expires_soon" && h("label", { className: "inline" }, "How many days before", h("input", { type: "number", min: 1, max: 365, value: f.on.days, className: "short", oninput: set(f.on, "days", true) })));
    const conds = f.if.map((k, i) => block("if", i, f.if.length, "funnel", { device: "Which device", group: "The device's group", by: "Who signed it", text: "What it says" }[k.field] ?? k.field, needsDevice("if", k) && noDevice(),
      h("div", { className: "sets" },
        h("select", { "aria-label": "Is or is not", onchange: set(k, "op") }, h("option", { value: "is", selected: k.op === "is" }, fieldOf(k.field)?.words), h("option", { value: "is_not", selected: k.op === "is_not" }, fieldOf(k.field)?.not)),
        h("input", { "aria-label": "Compared with", value: k.value, placeholder: { device: "a device's name", group: "a group", by: "an admin's name", text: "some words" }[k.field], list: "wf-" + k.field, autocomplete: "off", spellcheck: false, oninput: set(k, "value") }))));
    const steps = f.do.map((s, i) => (s.kind === "tell"
      ? block("do", i, f.do.length, "send", "Tell a channel", "",
        h("div", { className: "sets" },
          data.channels.length ? h("select", { "aria-label": "Channel", onchange: set(s, "channel") }, !data.channels.some((c) => c.name === s.channel) && h("option", { value: "", selected: true }, "Choose a channel"),
            data.channels.map((c) => h("option", { value: c.name, selected: c.name === s.channel }, `${c.name} (${c.where.replace(/^a chat at /, "")})`)))
            : h("button", { type: "button", className: "small", onclick: channelDialog }, icon("plus"), "Add a channel first")),
        h("label", {}, h("span", {}, "What to say"), h("textarea", { rows: 2, className: "say", placeholder: "Leave empty to say what happened, in knock's words.", value: s.text, oninput: set(s, "text") }),
          h("small", {}, "Your own words can hold ", ["{text}", named() && "{device}", "{by}", "{network}", "{time}"].filter(Boolean).map((w, j) => [j ? " " : "", h("code", {}, w)]), ", which are filled in.")))
      : block("do", i, f.do.length, "sign", "Prepare: " + lower(changeOf(s.change)?.words ?? s.change), needsDevice("do", s) && noDevice(),
        h("small", {}, changeOf(s.change)?.about),
        s.change === "renew" && h("label", { className: "inline" }, "For how many days", h("input", { type: "number", min: 1, max: 3650, value: s.days, className: "short", oninput: set(s, "days", true) })),
        s.change.endsWith("group") && h("div", { className: "sets" }, h("input", { "aria-label": "Group", value: s.group, placeholder: "a group, such as quarantine", list: "wf-group", autocomplete: "off", spellcheck: false, oninput: set(s, "group") })))));

    const stage = (zone, blocks, hole) => {
      const slot = h("div", { className: "slot" }, blocks, h("p", { className: "hole" + (blocks.length ? " more" : "") }, hole));
      // A place takes a block of its kind, whether the pointer has just come or is moving over it.
      const over = (e) => {
          if (!drag || drag.zone !== zone || (drag.from === "spare" && full(zone))) return;
          e.preventDefault();
          e.dataTransfer.dropEffect = drag.from === "spare" ? "copy" : "move";
          s.classList.add("over");
          if (zone === "on") return;
          const here = [...slot.querySelectorAll(":scope > .block")];
          let i = here.findIndex((b) => { const r = b.getBoundingClientRect(); return e.clientY < r.top + r.height / 2; });
          if (i < 0) i = here.length;
          if (landAt !== i || land.parentNode !== slot) { slot.insertBefore(land, here[i] ?? slot.querySelector(".hole")); landAt = i; }
      };
      const s = h("section", { className: "spot " + zone, "aria-label": SPOT[zone][1], ondragenter: over, ondragover: over,
        ondragleave: (e) => { if (!s.contains(e.relatedTarget)) { s.classList.remove("over"); land.remove(); landAt = -1; } },
        ondrop: (e) => {
          if (!drag || drag.zone !== zone) return;
          e.preventDefault();
          const d = drag, at = landAt;
          endDrag();
          if (d.from === "spare") put(zone, d.make(), at);
          else if (zone !== "on") move(zone, d.index, at > d.index ? at - 1 : at);
        } },
      h("h2", {}, icon(SPOT[zone][0]), SPOT[zone][1], h("small", {}, SPOT[zone][2])), slot);
      return s;
    };

    const bin = (e) => { if (drag?.from === "lane") { e.preventDefault(); e.dataTransfer.dropEffect = "move"; shelf.classList.add("bin"); } };
    const shelf = h("aside", { className: "shelf", "aria-label": "Blocks", ondragenter: bin, ondragover: bin,
      ondragleave: (e) => { if (!shelf.contains(e.relatedTarget)) shelf.classList.remove("bin"); },
      ondrop: (e) => { if (drag?.from !== "lane") return; e.preventDefault(); const d = drag; endDrag(); take(d.zone, d.index); } },
    h("h2", {}, "Blocks"), h("p", { className: "quiet" }, "Drag a block into its place, or click it."),
    spares().map(([zone, items]) => [h("h3", {}, icon(SPOT[zone][0]), SPOT[zone][1]),
      items.map((x) => {
        const off = full(zone) ? "This place is full." : needsDevice(zone, x.make()) && f.on && !named() ? `“${trigger(f.on.event).words}” names no device.` : "";
        return h("button", { type: "button", className: "block spare " + zone, draggable: !off, ...(off && { "aria-disabled": "true" }), title: off || x.about,
          ondragstart: (e) => { if (off) return e.preventDefault(); startDrag(e, { from: "spare", zone, make: x.make }, x.title); }, ondragend: endDrag,
          onclick: () => { if (off) return say(off, true); refocus = [zone, zone === "on" ? 0 : f[zone].length, -1]; put(zone, x.make(), -1); } },
        h("span", { className: "grip", "aria-hidden": "true" }, icon("grip")), h("span", { className: "what" }, x.title));
      })]),
    h("p", { className: "bin-note", "aria-hidden": "true" }, icon("trash"), "Drop it here to remove it"));

    const busy = data.trying.busy;
    box.replaceChildren(...[
      h("header", { className: "head" }, h("div", {}, h("p", { className: "crumb" }, h("button", { type: "button", className: "link", onclick: leave }, "Workflows"), " / "), h("h1", {}, editing.title)),
        actions(h("button", { type: "button", onclick: leave }, "Cancel"), h("button", { type: "button", className: "main save", disabled: busy, onclick: (e) => save(e.currentTarget) }, busy ? "Waiting for the password" : "Save workflow"))),
      h("div", { className: "maker" }, shelf,
        h("div", { className: "lane" },
          h("div", { className: "row top naming" },
            h("label", {}, h("span", {}, "Name"), h("input", { name: "name", value: f.name, placeholder: "new-devices", autocomplete: "off", spellcheck: false, maxLength: 32, oninput: set(f, "name") }), h("small", {}, "Lower-case letters, digits and hyphens.")),
            h("label", {}, h("span", {}, "At most once every"), h("span", { className: "unit" }, h("input", { type: "number", min: 0, max: 10080, value: f.every || "", placeholder: "no limit", oninput: set(f, "every", true) }), "minutes"),
              h("small", {}, "What happens sooner is counted and not acted on."))),
          stage("on", on ? [on] : [], on ? "Drop another start here to replace it" : "Drag what starts it here"),
          h("div", { className: "joint", "aria-hidden": "true" }),
          stage("if", conds, conds.length ? "Drop another condition here" : "No condition: it runs every time. Drop a condition here to narrow it"),
          h("div", { className: "joint", "aria-hidden": "true" }),
          stage("do", steps, steps.length ? "Drop another step here" : "Drag what it does here"),
          h("section", { className: "card reading" }, h("h2", {}, "In words"), reads, todo, problem(), rootNote()),
          list("wf-device", st().devices.map((d) => d.name)), list("wf-group", t.groupNames()), list("wf-by", (st().admins ?? []).map((a) => a.name)), list("wf-text", []))),
    ]);
    touch();
    shelf.scrollTop = scrolled;
    if (refocus) {
      const [zone, i, tool] = refocus;
      refocus = null;
      const b = box.querySelectorAll(`.spot.${zone} .slot > .block`)[i];
      // A block at the end cannot move further: the button that still works gets the focus.
      const moves = [...(b?.querySelectorAll(".blocktools button") ?? [])];
      (tool < 0 ? b?.querySelector("input, select, textarea, .blocktools button") : [moves[tool], ...moves].find((x) => x && !x.disabled))?.focus();
    }
  }

  function view() {
    if (editing && data) drawBuilder();
    else if (data) draw();
    else box.replaceChildren(h("p", { className: "quiet" }, "Looking at this computer's workflows…"));
    look();
    return [box];
  }
  // Something for the navigation to count: what waits to be signed.
  const waiting = () => { if (!asked) look(); return prepared().length; };
  return { view, waiting, look };
}

// The demonstration on the first screen. It shows what each device answers;
// nothing here talks to a network.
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
  const houses = [...demo.querySelectorAll(".houses li")];
  let run = 0;
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  for (const b of demo.querySelectorAll("[data-move]")) b.addEventListener("click", () => {
    const m = moves[b.dataset.move], mine = ++run;
    for (const x of demo.querySelectorAll("[data-move]")) x.setAttribute("aria-pressed", String(x === b));
    entry.className = "entry sent";
    entry.querySelector(".what").textContent = m.what;
    entry.querySelector(".sig").textContent = m.sig;
    moral.textContent = "";
    for (const h of houses) { h.className = "checking"; h.querySelector(".says").textContent = "checking"; }
    houses.forEach((h, i) => setTimeout(() => {
      if (mine !== run) return;
      h.className = m.ok ? "yes" : "no";
      h.querySelector(".says").textContent = m.says;
      if (i === houses.length - 1) { entry.className = "entry " + (m.ok ? "yes" : "no"); moral.textContent = m.moral; }
    }, still ? 0 : 450 + i * 350));
  });
}

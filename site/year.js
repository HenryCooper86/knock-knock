// "One year of one network": a list of days beside a diagram. Picking a day
// sets the clock, and Play runs the year from the start. Each part of the
// drawing says in data-on, data-off, data-bad and data-gone at which steps it
// is there, turned off, taken over or removed: "3-6,8-" means steps 3 to 6 and
// from 8 on. Step 0 is the day before anything is signed. Nothing here talks
// to a network.
const root = document.getElementById("year");
if (root) {
  const rows = [...root.querySelectorAll(".year-step")], stage = root.querySelector(".year-stage");
  const day = document.getElementById("year-day"), entry = document.getElementById("year-entry"), by = document.getElementById("year-by");
  const steps = [{ day: day.textContent, entry: entry.textContent, by: "" }, ...rows.map((r) => r.dataset)];
  const spans = (text) => text.split(",").map((part) => { const [a, b] = part.split("-"); return [Number(a), part.includes("-") ? (b === "" ? Infinity : Number(b)) : Number(a)]; });
  const parts = ["on", "off", "bad", "gone"].flatMap((kind) => [...root.querySelectorAll(`[data-${kind}]`)].map((el) => ({ el, kind, spans: spans(el.dataset[kind]) })));
  let timer = 0;
  const show = (now) => {
    for (const p of parts) p.el.classList.toggle(p.kind, p.spans.some(([a, b]) => now >= a && now <= b));
    rows.forEach((r, i) => {
      r.classList.toggle("now", i + 1 === now);
      r.querySelector("button").setAttribute("aria-expanded", String(i + 1 === now));
    });
    const s = steps[now];
    day.textContent = s.day; entry.textContent = s.entry; by.textContent = s.by;
    stage.dataset.step = String(now);
  };
  const play = document.createElement("button");
  play.type = "button";
  play.className = "year-play";
  const stop = () => { clearInterval(timer); timer = 0; play.textContent = "Play the year"; };
  play.addEventListener("click", () => {
    if (timer) return stop();
    let now = 0;
    show(now);
    play.textContent = "Stop";
    timer = setInterval(() => { show(++now); if (now === steps.length - 1) stop(); }, 2200);
  });
  // Each heading becomes a button, so a day is picked with a click or a key.
  rows.forEach((r, i) => {
    const h = r.querySelector("h3"), b = document.createElement("button");
    b.type = "button";
    b.append(...h.childNodes);
    h.append(b);
    b.addEventListener("click", () => { stop(); show(i + 1); });
  });
  root.querySelector(".year-clock").append(play);
  root.classList.add("live");
  stop();
  show(1);
}

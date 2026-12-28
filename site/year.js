// "One year of one network": a diagram that stays in place while its steps scroll
// past. The scroll position is the clock, so scrolling back rewinds it. Each
// part of the drawing says in data-on, data-off, data-bad and data-gone at
// which steps it is there, turned off, taken over or removed: "3-6,8-" means
// steps 3 to 6 and from 8 on. Nothing here talks to a network.
const root = document.getElementById("year");
if (root) {
  const steps = [...root.querySelectorAll(".year-step")], stage = root.querySelector(".year-stage");
  const day = document.getElementById("year-day"), entry = document.getElementById("year-entry"), by = document.getElementById("year-by");
  const spans = (text) => text.split(",").map((part) => { const [a, b] = part.split("-"); return [Number(a), part.includes("-") ? (b === "" ? Infinity : Number(b)) : Number(a)]; });
  const parts = ["on", "off", "bad", "gone"].flatMap((kind) => [...root.querySelectorAll(`[data-${kind}]`)].map((el) => ({ el, kind, spans: spans(el.dataset[kind]) })));
  let frame = 0, shown = -1;
  const show = (now) => {
    if (now === shown) return;
    shown = now;
    for (const p of parts) p.el.classList.toggle(p.kind, p.spans.some(([a, b]) => now >= a && now <= b));
    steps.forEach((s, i) => s.classList.toggle("now", i === now));
    const s = steps[now].dataset;
    day.textContent = s.day; entry.textContent = s.entry; by.textContent = s.by;
    stage.dataset.step = String(now);
  };
  const update = () => {
    frame = 0;
    // The step being read is the last one whose top has passed the eye line.
    const eye = innerHeight * (matchMedia("(max-width: 960px)").matches ? 0.8 : 0.55);
    let now = 0;
    steps.forEach((s, i) => { if (s.getBoundingClientRect().top < eye) now = i; });
    show(now);
  };
  const ask = () => { frame ||= requestAnimationFrame(update); };
  root.classList.add("live");
  addEventListener("scroll", ask, { passive: true });
  addEventListener("resize", ask);
  update();
}

// The woodpecker beside the diagram. It is filmed footage with its green screen
// removed: the body is a short film and the perch a still picture, so the body
// can tip forward and knock on the diagram's frame while the feet stay put.
// It knocks now and then, when it is clicked, and when the admin signs a change
// in the diagram; it flinches when a forged change is refused. It stays there.
// It also notices the pointer when that comes close: it leans its beak towards
// a pointer in front of it, and glances round at one that moves beside or
// behind it. It glances and goes back to what it was doing, as a bird does.
// It is never held in a pose until the pointer leaves: that is a picture, and
// looks like one.
// A second, smaller bird follows the page: once the first screen has scrolled
// away it sits in the corner of the window and knocks on the window's edge
// when another section arrives. Nothing here is needed for the page to work.
// On a screen too narrow for the bird to stand beside the diagram, it stands
// on the diagram's corner and knocks on the edge of the window. On a phone
// the second bird would cover what is being read, so it sits in the bar at
// the top and knocks on the Menu button.

const home = document.getElementById("pecker");
const wide = matchMedia("(min-width: 1121px)"), roomy = matchMedia("(min-width: 761px)");
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const BASE = "/assets/woodpecker/";

// Lengths are in the film's own pixels: it is 780 wide and 940 tall.
const HIP = [285, 719.5]; // the point the body turns about
const WALL = 877; // where the diagram's frame stands, measured from the film's left edge
const MARK = 286; // the height style.css puts the knock mark at
// The film runs there and back: in profile until GLANCE, a look round until BACK, profile again until END.
const GLANCE = 2.87, BACK = 5.13, END = 8;
// Where the beak tip is while in profile, as [seconds into the film, x, y].
const TIPS = [[0, 722, 193], [0.33, 725, 186], [0.47, 721, 148], [0.6, 723, 132], [2.07, 725, 134], [2.2, 733, 116], [2.33, 739, 128], [2.87, 743, 130]];
const STILL_TIP = [725, 132];
const EYE = [640, 140]; // about where the eye is while in profile
const SIGHT = 2200; // how far the bird sees the pointer: not quite three times its own width
const REST = (Math.atan2(STILL_TIP[0] - HIP[0], HIP[1] - STILL_TIP[1]) * 180) / Math.PI; // where the beak points at rest, from the hip

function tipAt(seconds) {
  let t = seconds > BACK ? END - seconds : seconds; // the way back mirrors the way there
  if (t > GLANCE) t = GLANCE;
  let a = TIPS[0];
  for (const b of TIPS) {
    if (b[0] >= t) {
      const k = b[0] === a[0] ? 0 : (t - a[0]) / (b[0] - a[0]);
      return [a[1] + (b[1] - a[1]) * k, a[2] + (b[2] - a[2]) * k];
    }
    a = b;
  }
  return [a[1], a[2]];
}

// How far the body must turn for the beak tip to reach the frame, and how high it lands.
function aim(tip) {
  const dx = tip[0] - HIP[0], up = HIP[1] - tip[1], reach = Math.hypot(dx, up);
  const lean = Math.atan2(dx, up), full = Math.asin(Math.min(1, (WALL - HIP[0]) / reach));
  return { turn: ((full - lean) * 180) / Math.PI, y: HIP[1] - reach * Math.cos(full) };
}

function picture(name, kind) {
  const img = new Image();
  img.alt = "";
  img.className = kind;
  img.draggable = false;
  img.decoding = "async";
  img.src = BASE + name;
  return img;
}

// The first screen has scrolled away once it is behind the bar at the top,
// which stays where it is: a link to a section stops right there.
function under() {
  const bar = document.querySelector(".top");
  const tall = bar && getComputedStyle(bar).position === "sticky" ? Math.ceil(bar.getBoundingClientRect().height) + 4 : 0;
  return { rootMargin: `-${tall}px 0px 0px 0px` };
}

// perchIn puts a bird in box. follows says that it is the second bird, which
// is there only while the first screen is away.
function perchIn(box, follows) {

  // Safari and touch screens get an animated picture: several of them play a
  // transparent film with its background showing, as a box round the bird.
  const safari = /safari/i.test(navigator.userAgent) && !/chrome|chromium|android|edg/i.test(navigator.userAgent);
  const plain = safari || matchMedia("(pointer: coarse)").matches;
  let film = null, body;
  if (calm.matches) body = picture("body-still.webp", "body");
  else if (plain) body = picture("body.webp", "body");
  else {
    film = document.createElement("video");
    film.className = "body";
    film.muted = true;
    film.loop = true;
    film.playsInline = true;
    film.disablePictureInPicture = true;
    film.preload = "auto";
    film.poster = BASE + "body-still.webp";
    film.src = BASE + "body.webm";
    body = film;
  }
  const perch = picture("perch.webp", "perch"), ring = picture("knock.svg", "ring");
  box.append(body, perch, ring);

  // Jumping about in the film needs it to be seekable; where it is not, the bird just keeps its pose.
  const reach = (t) => film && film.seekable.length > 0 && film.seekable.end(film.seekable.length - 1) >= t;

  // A film that will not play is swapped for the still picture.
  const freeze = () => {
    if (!film) return;
    const still = picture("body-still.webp", "body");
    film.replaceWith(still);
    body = still;
    film = null;
  };
  if (film) film.addEventListener("error", freeze);

  // Whether the bird has room: on some widths the words reach its corner, and it steps aside.
  function room() {
    // The bird fills less of its picture higher up: the crest starts an eighth of the way in, the tail at the edge.
    const c = box.getBoundingClientRect(), top = c.top + c.height * 0.03, waist = c.top + c.height * 0.45, range = document.createRange();
    for (const el of box.parentElement.children) {
      if (el === box) continue;
      range.selectNodeContents(el);
      for (const r of range.getClientRects()) {
        const left = c.left + c.width * (r.top < waist ? 0.12 : 0.02);
        if (r.right > left - 10 && r.left < c.right && r.bottom > top - 10 && r.top < c.bottom) return false;
      }
    }
    return true;
  }

  let tight = false, seen = true, busy = false, timer = 0, away = false;
  const shown = () => (follows ? away : !tight);
  const live = () => shown() && seen && !document.hidden;

  // What the pointer does to the bird: lean is how far the body is turned
  // towards it, in degrees. stirred says that the pointer has moved since the
  // bird last looked round, curious that it means to look round, and since
  // when it last had reason to. rest is how long it stays in profile between
  // two looks, in seconds, and differs from look to look.
  let lean = 0, pointer = null, queued = false, stirred = false, curious = false, since = 0, rest = 2.5;

  function roll() {
    if (!film) return;
    // A pause that overtakes a play is no failure; only a film that may not or cannot play is.
    if (live() && !busy) film.play().catch((e) => { if (e.name !== "AbortError") freeze(); });
    else film.pause();
  }
  // A pointer that moves near the bird makes it look round sooner than the
  // film would by itself. The film is moved once, to where the look begins,
  // and then plays on: through the look, back into profile, and on with
  // whatever the bird does next. The look in the film has a second in which
  // the bird hardly moves, and a film kept there looks frozen.
  // To begin the look the bird waits until it has been in profile for a
  // while, and until its pose is close to the one the look starts from, so
  // that the head does not jump.
  const START = tipAt(GLANCE);
  const inProfile = (t) => (t >= BACK ? t - BACK : t + END - BACK); // seconds since the film last came out of the look
  function glance() {
    if (!curious) return;
    // It lets it be when the pointer has been still or away for a while, or the film cannot be moved.
    if (!film || !live() || !reach(BACK) || performance.now() - since > 3000) { curious = false; return; }
    const t = film.currentTime;
    if (t > GLANCE - 0.4 && t < BACK) { curious = stirred = false; return; } // it is looking round as it is
    if (!busy && inProfile(t) > rest) {
      const tip = tipAt(t);
      if (Math.hypot(tip[0] - START[0], tip[1] - START[1]) < 26) {
        film.currentTime = GLANCE;
        curious = stirred = false;
        rest = 2.2 + Math.random() * 2;
        return;
      }
    }
    requestAnimationFrame(glance);
  }

  function watch() {
    queued = false;
    let turn = 0, look = false;
    if (pointer && live() && !calm.matches) {
      const c = box.getBoundingClientRect(), x = ((pointer[0] - c.left) / c.width) * 780, y = ((pointer[1] - c.top) / c.height) * 940;
      const far = Math.hypot(x - EYE[0], y - EYE[1]);
      if (far < SIGHT) {
        // In front of the beak the body leans after it, more the nearer it is. Anywhere else the head turns.
        if (x > EYE[0] + 60) {
          const off = (Math.atan2(x - HIP[0], HIP[1] - y) * 180) / Math.PI - REST;
          turn = Math.max(-8, Math.min(6, off * 0.3)) * Math.min(1, 2 * (1 - far / SIGHT));
        } else look = true;
      }
    }
    turn = Math.round(turn * 10) / 10;
    if (turn !== lean) {
      lean = turn;
      body.style.transform = lean ? `rotate(${lean}deg)` : "";
    }
    if (look && stirred && film) {
      since = performance.now();
      if (!curious) {
        curious = true;
        requestAnimationFrame(glance);
      }
    }
  }
  const soon = () => { if (!queued) { queued = true; requestAnimationFrame(watch); } };
  addEventListener("pointermove", (e) => { if (e.pointerType === "mouse") { pointer = [e.clientX, e.clientY]; stirred = true; soon(); } }, { passive: true });
  document.documentElement.addEventListener("pointerleave", () => { pointer = null; soon(); });
  addEventListener("scroll", soon, { passive: true });
  function fit() {
    if (follows) return roll();
    // Only beside the diagram can the words be in the bird's way.
    tight = wide.matches && !room();
    box.classList.toggle("tight", tight);
    roll();
  }

  // One knock is two strikes. Returns false when the bird is looking round and was not told to turn back.
  function knock(now) {
    if (!live() || busy || calm.matches) return true;
    let tip = STILL_TIP;
    if (film) {
      let t = film.currentTime;
      if (t > GLANCE && t < BACK) {
        if (!now || !reach(BACK)) return false;
        t = BACK;
        film.currentTime = BACK;
      }
      film.pause();
      tip = tipAt(t);
    }
    const { turn, y } = aim(tip), at = `translateY(${((y - MARK) * box.clientWidth) / 780}px) `;
    busy = true;
    const swing = body.animate([
      { transform: `rotate(${lean}deg)`, easing: "ease-out" },
      { transform: "rotate(-5deg)", offset: 0.145, easing: "cubic-bezier(.6,0,1,.7)" },
      { transform: `rotate(${turn}deg)`, offset: 0.237, easing: "ease-out" },
      { transform: "rotate(-4deg)", offset: 0.474, easing: "cubic-bezier(.6,0,1,.7)" },
      { transform: `rotate(${turn}deg)`, offset: 0.566, easing: "cubic-bezier(.2,.7,.3,1)" },
      { transform: `rotate(${lean}deg)` },
    ], { duration: 760 });
    ring.animate([
      { opacity: 0, transform: at + "scale(.5)" },
      { opacity: 0, transform: at + "scale(.5)", offset: 0.23 },
      { opacity: 1, transform: at + "scale(.8)", offset: 0.25 },
      { opacity: 0, transform: at + "scale(1.3)", offset: 0.47 },
      { opacity: 0, transform: at + "scale(.5)", offset: 0.55 },
      { opacity: 1, transform: at + "scale(.8)", offset: 0.58 },
      { opacity: 0, transform: at + "scale(1.3)", offset: 0.92 },
      { opacity: 0, transform: at + "scale(1.3)" },
    ], { duration: 760 });
    // On the second strike the film jumps to the look round, so the bird knocks and then glances at you.
    setTimeout(() => { if (reach(GLANCE)) film.currentTime = GLANCE; }, 430);
    const done = () => { busy = false; roll(); };
    swing.onfinish = done;
    swing.oncancel = done;
    return true;
  }

  function flinch() {
    if (!live() || busy || calm.matches) return;
    body.animate([0, -4, 3, -3, 2, 0].map((turn) => ({ transform: `rotate(${turn}deg)` })), { duration: 520, easing: "ease-in-out" });
  }

  const later = (ms) => { clearTimeout(timer); timer = setTimeout(auto, ms); };
  function auto() {
    if (live() && !knock(false)) return later(1300);
    later(7000 + Math.random() * 4000);
  }

  box.addEventListener("click", () => { if (knock(true)) later(8000); });

  if (follows) {
    new IntersectionObserver(([e]) => {
      if (away === !e.isIntersecting) return;
      away = !e.isIntersecting;
      box.classList.toggle("here", away);
      roll();
      if (shown() && !calm.matches) box.animate([{ opacity: 0, transform: "translateY(1.5rem)" }, { opacity: 1, transform: "none" }], { duration: 420, easing: "cubic-bezier(.2,.7,.3,1)" });
    }, under()).observe(home.closest(".hero"));
    // site.js says when another section has arrived.
    document.addEventListener("knock-knock", () => { if (knock(true)) later(8000); });
  } else {
    // The diagram's own buttons: the admin's signed change is a knock, a refused forgery a flinch.
    const demo = document.getElementById("demo");
    if (demo) {
      let was = demo.className;
      new MutationObserver(() => {
        const c = demo.className;
        if (/\bknock\b/.test(c) && !/\bknock\b/.test(was)) { if (knock(true)) later(8000); }
        else if (/\brefused\b/.test(c) && !/\brefused\b/.test(was)) flinch();
        was = c;
      }).observe(demo, { attributes: true, attributeFilter: ["class"] });
    }
    new ResizeObserver(fit).observe(box.parentElement);
  }

  new IntersectionObserver(([e]) => { seen = e.isIntersecting; roll(); }).observe(box);
  document.addEventListener("visibilitychange", roll);
  wide.addEventListener("change", fit);
  roomy.addEventListener("change", fit);

  // Show the bird once both of its pictures are there.
  let waiting = 2;
  const ready = () => {
    if (--waiting) return;
    box.classList.add("on");
    fit();
    later(1600);
  };
  const whenLoaded = (img) => (img.complete && img.naturalWidth ? ready() : img.addEventListener("load", ready, { once: true }));
  whenLoaded(perch);
  if (film) film.readyState >= 2 ? ready() : film.addEventListener("loadeddata", ready, { once: true });
  else whenLoaded(body);
}

if (home && home.animate) {
  let first = false, second = false;
  const one = () => {
    if (first) return;
    first = true;
    perchIn(home, false);
  };
  if (document.readyState === "complete") setTimeout(one, 200);
  else addEventListener("load", () => setTimeout(one, 200), { once: true });

  // The second bird is made when the first screen scrolls away for the first time.
  const hero = home.closest(".hero");
  if (hero) {
    new IntersectionObserver(([e], watcher) => {
      if (e.isIntersecting || second) return;
      second = true;
      watcher.disconnect();
      const box = document.createElement("div");
      box.className = "pecker follow";
      box.setAttribute("aria-hidden", "true");
      // In the corner of the window, or on a phone in the bar at the top, before its Menu button.
      const bar = document.querySelector(".top"), menu = bar && bar.querySelector(".menu");
      const place = () => {
        const up = !roomy.matches && menu;
        box.classList.toggle("up", !!up);
        if (up) menu.before(box);
        else document.body.append(box);
      };
      place();
      roomy.addEventListener("change", place);
      perchIn(box, true);
    }, under()).observe(hero);
  }
}

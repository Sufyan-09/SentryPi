/* SentryPi landing page motion.
 *
 * One requestAnimationFrame loop runs the whole page. Lenis smooths the scroll, then each
 * pinned section reads its own position and writes styles directly. Under reduced motion the
 * page still follows the scrollbar, without smoothing and without ambient movement.
 */
import Lenis from '/vendor/lenis.mjs';
import { HOLDS, createScene } from '/landing/scene.mjs';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const range = (v, a, b) => clamp((v - a) / (b - a));
const ease = (t) => 1 - (1 - t) ** 3;
const smooth = (t) => t * t * (3 - 2 * t);

const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
const lenis = still ? null : new Lenis({ lerp: 0.085, smoothWheel: true, wheelMultiplier: 0.9 });

function pinned(section) {
  const rect = section.getBoundingClientRect();
  return { p: clamp(-rect.top / Math.max(1, rect.height - innerHeight)), seen: rect.bottom > 0 && rect.top < innerHeight };
}

/* ── the stage ─────────────────────────────────────────────────── */
const stage = $('.stage');
const beats = $$('.beat');
const railFill = $('.rail span');
let scene = null;

function show(node, opacity, shift) {
  node.style.opacity = opacity.toFixed(3);
  // A faded beat must not be clickable or read by assistive tech in place of the current one.
  node.style.visibility = opacity < 0.01 ? 'hidden' : 'visible';
  node.style.translate = `0 ${shift.toFixed(1)}px`;
}

function driveStage(p) {
  beats.forEach((node, i) => {
    const [from, to] = HOLDS[i];
    const enter = i === 0 ? 1 : ease(range(p, from - 0.035, from + 0.02));
    const leave = i === beats.length - 1 ? smooth(range(p, 0.95, 1)) : smooth(range(p, to, to + 0.035));
    show(node, enter * (1 - leave), (1 - enter) * 56 - leave * 56);
  });
  railFill.style.transform = `scaleY(${p.toFixed(4)})`;
  scene?.setProgress(p);
}

/* ── the console wipe ──────────────────────────────────────────── */
const views = $('.views');
const screen = $('.screen');
const proShot = $('.screen-pro');
const edge = $('.screen-edge');
const homeText = $('[data-view="home"]');
const proText = $('[data-view="pro"]');

function driveViews(p) {
  const wipe = smooth(range(p, 0.24, 0.74));
  proShot.style.clipPath = `inset(0 0 0 ${((1 - wipe) * 100).toFixed(2)}%)`;
  edge.style.transform = `translate3d(${((1 - wipe) * screen.clientWidth - 1).toFixed(1)}px, 0, 0)`;
  edge.style.opacity = String(Math.min(range(wipe, 0, 0.03), 1 - range(wipe, 0.97, 1)));
  const swap = range(wipe, 0.4, 0.6);
  show(homeText, 1 - range(swap, 0, 0.5), -swap * 14);
  show(proText, range(swap, 0.5, 1), (1 - swap) * 14);
}

/* ── lines that light as they pass the middle, and the ring ────── */
const lines = $$('.promises p');
const ring = $('#close-ring');
const closing = $('.close');
ring.append(window.dialFace({ labels: false }));

function drivePlain() {
  const rects = lines.map((l) => l.getBoundingClientRect());
  const end = closing.getBoundingClientRect();
  rects.forEach((r, i) => {
    if (r.bottom < 0 || r.top > innerHeight) return;
    const middle = (r.top + r.height / 2) / innerHeight;
    lines[i].style.opacity = (0.3 + 0.7 * smooth(range(middle, 0.95, 0.62))).toFixed(3);
    lines[i].style.translate = `${((middle - 0.5) * (i - 1 || 0.35) * -60).toFixed(1)}px 0`;
  });
  if (end.top < innerHeight) ring.style.rotate = `${((end.top / innerHeight) * -38).toFixed(2)}deg`;
}

/* ── entrances ─────────────────────────────────────────────────── */
const arrive = new IntersectionObserver((entries) => {
  for (const entry of entries) {
    if (!entry.isIntersecting) continue;
    entry.target.classList.add('in');
    arrive.unobserve(entry.target);
  }
}, { rootMargin: '0px 0px -12% 0px' });
for (const node of $$('.inside h2, .inside dl > div, .close-copy > *')) {
  node.classList.add('glide');
  arrive.observe(node);
}

/* ── in-page links glide ───────────────────────────────────────── */
for (const link of $$('a[href^="#"]')) {
  link.addEventListener('click', (event) => {
    const target = $(link.getAttribute('href'));
    if (!target || !lenis) return;
    event.preventDefault();
    lenis.scrollTo(target.id === 'top' ? 0 : target, { duration: 1.8 });
    history.replaceState(null, '', link.getAttribute('href'));
  });
}

/* ── the loop ──────────────────────────────────────────────────── */
const nav = $('.nav');
let lastStage = -1;
let dirty = true;

function frame(now) {
  lenis?.raf(now);
  const a = pinned(stage);
  const b = pinned(views);
  nav.style.setProperty('--nav-solid', a.p < 1 ? '0' : '1');
  if (a.seen) {
    const moved = Math.abs(a.p - lastStage) > 0.00004;
    if (moved) { lastStage = a.p; driveStage(a.p); }
    if (scene && (moved || dirty || !still)) { scene.render(now, still); dirty = false; }
  }
  if (b.seen) driveViews(b.p);
  drivePlain();
  requestAnimationFrame(frame);
}
requestAnimationFrame(frame);

createScene($('#scene')).then((made) => {
  scene = made;
  scene.setProgress(Math.max(0, lastStage));
  scene.render(performance.now(), still);
  document.documentElement.classList.add('scene-ready');
  new ResizeObserver(() => { scene.resize(); dirty = true; }).observe($('#scene'));
}).catch(() => {
  // No WebGL: the still picture stays, and the copy carries the story.
  document.documentElement.classList.add('scene-still');
});

const section = document.querySelector('.session');
const desk = document.querySelector('#desk');
const photo = desk.querySelector('img');
const copy = desk.querySelector('div');
const choices = document.querySelector('.choices');
const studio = document.createElement('div');
studio.id = 'studio';
studio.setAttribute('aria-hidden', 'true');
studio.setAttribute('inert', '');
studio.dataset.mode = 'static';
studio.innerHTML = '<div class="daylight"></div><div class="plate"><img id="still" alt="" decoding="async"><canvas id="frames"></canvas></div><canvas id="portrait" tabindex="-1"></canvas>';
const still = studio.querySelector('#still');
const plate = studio.querySelector('.plate');
const canvas = studio.querySelector('#portrait');
const frames = studio.querySelector('#frames');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const queue = window.queueModel || (load => load());

let near = false, visible = false, posterReady = false, posterStarted = false;
let layout, start = 0, distance = 1, generation = 0, pending = false;
let viewer, sequence;
const progress = () => Math.max(0, Math.min(1, (window.scrollY - start) / distance));
const inView = () => visible && !desk.hidden && !document.hidden;

// The grid image stays in place. Reveal only a decoded poster, a successfully
// drawn frame, or a WebGL frame acknowledged by the renderer's GPU fence.
function reveal() {
  const ready = posterReady || studio.dataset.frame || studio.dataset.mode === 'live';
  section.dataset.backdrop = ready && layout ? 'ready' : 'loading';
  margins();
}
async function loadPoster() {
  if (posterStarted) return;
  posterStarted = true;
  still.src = matchMedia('(max-width: 600px)').matches
    ? './portrait-3d/views/narrow.webp'
    : './portrait-3d/views/front.webp?v=2';
  try {
    await still.decode();
    posterReady = true;
    reveal();
  } catch {
    // Leave the embedded 4:3 image in view. 3D can still succeed independently.
    posterStarted = false;
  }
}

// Extend the original table to the edges of wide viewports at the current angle.
const extensions = [-1, 1].map(side => {
  const edge = document.createElement('canvas');
  edge.className = 'wood-margin';
  edge.style[side < 0 ? 'left' : 'right'] = '0';
  studio.prepend(edge);
  return {side, edge};
});
let lastLayout, lastAngle;
function margins() {
  const t = (studio.dataset.frame || 0) / 60;
  if (!layout || (!t && !posterReady) || studio.dataset.mode === 'live' ||
      (layout === lastLayout && lastAngle === t)) return;
  const {cx, cy, width, unit} = layout;
  const src = t === 0 ? still : frames;
  const w = t === 0 ? still.naturalWidth : frames.width;
  const h = t === 0 ? still.naturalHeight : frames.height;
  const yaw = 25 * t * Math.PI / 180;
  const elev = (13 * t + 2.25 * Math.sin(t * Math.PI)) * Math.PI / 180;
  const slope = Math.sin(yaw) * (3376 * Math.sin(elev) + 341) /
    (Math.cos(yaw) * (3376 + 341 * Math.sin(elev)) - 24 * Math.cos(elev));
  for (const {side, edge} of extensions) {
    const n = Math.ceil(side < 0 ? cx - .85 * unit : width - cx - 1.65 * unit);
    edge.hidden = n <= 0;
    if (n <= 0) continue;
    const span = Math.min(n, .29 * unit);
    const crop = w * span / (unit * 2.5);
    const shear = slope * (1 + span / n);
    edge.width = n + 1;
    edge.height = Math.ceil(unit * 1.2);
    edge.style.top = cy - unit * .4 + 'px';
    const ctx = edge.getContext('2d');
    ctx.setTransform(-1, -shear, 0, 1, edge.width, side > 0 ? edge.width * shear : 0);
    ctx.drawImage(src, side > 0 ? w - crop : 0, 0, crop, h, 0, 0, edge.width, unit * 1.2);
    if (side < 0 && shear > 0) {
      ctx.drawImage(src, 0, h * .73, crop, h * .27, 0, unit * 1.2 - .75, edge.width, unit * .33);
    }
  }
  lastLayout = layout;
  lastAngle = t;
}

function measure() {
  if (desk.hidden) return;
  const box = section.getBoundingClientRect();
  const bounds = photo.getBoundingClientRect();
  if (!box.width || !box.height || !bounds.width) return;
  const width = box.width;
  const cx = bounds.left + bounds.width / 2 - box.left;
  const cy = bounds.top + bounds.height / 2 - box.top;
  const desktop = matchMedia('(min-width:961px)').matches;
  const unit = desktop
    ? Math.min(bounds.width * 1.43, (copy.getBoundingClientRect().left - box.left - cx - 25) / .404, (cx - 18) / .41)
    : Math.min(width, bounds.width * 1.136, (cy + box.top - choices.getBoundingClientRect().bottom - 5) / .37);
  if (unit <= 0) return;
  const center = box.top + window.scrollY + cy - .195 * unit;
  const vh = document.documentElement.clientHeight;
  distance = Math.max(.77 * vh, .62 * unit);
  start = center - vh * .5 - distance * .5;
  const height = desktop ? box.height : Math.min(box.height, Math.ceil(cy + .8 * unit));
  const next = {width, height, unit, cx, cy};
  if (!layout || Object.entries(next).some(([key, value]) => value !== layout[key])) {
    layout = next;
    canvas.style.height = height + 'px';
    const top = cy - .4 * unit;
    Object.assign(plate.style, {
      left: cx - .85 * unit + 'px', top: top + 'px',
      width: 2.5 * unit + 'px', height: 1.2 * unit + 'px'
    });
    studio.style.setProperty('--light-end', Math.max(0, top) + 'px');
    studio.style.setProperty('--desk-fade', cy + .353 * unit + 'px');
    studio.style.setProperty('--text-safe', cy + .62 * unit + 'px');
    studio.style.setProperty('--wash-end', cy + .79 * unit + 'px');
    viewer?.resize(next);
    reveal();
  }
  sequence?.wake();
}

// Software/limited GPUs only. Use the same 60 original WebPs, with one fetch
// in flight. A fast scroll skips intermediate transfers, not camera positions.
function makeSequence() {
  const ctx = frames.getContext('2d', {alpha:true});
  const controller = new AbortController();
  const loaded = new Map(), failed = new Set(), decoded = new Map();
  let fetching = false, decoding = false, raf = 0, previous = 0, at = progress();
  const stopped = () => controller.signal.aborted;
  function wake() {
    if (!raf && !decoding && !stopped() && inView()) raf = requestAnimationFrame(draw);
  }
  async function getFrame(index) {
    fetching = true;
    try {
      const result = await queue(async () => {
        if (stopped() || !inView()) return;
        const res = await fetch('./portrait-3d/views/' + index + '.webp', {signal:controller.signal});
        if (!res.ok) throw Error('Frame unavailable');
        return res.blob();
      });
      if (!result || stopped()) return;
      loaded.set(index, result);
      studio.dataset.views = String(loaded.size);
    } catch {
      failed.add(index);
    } finally {
      fetching = false;
      wake();
    }
  }
  async function draw(now) {
    raf = 0;
    if (stopped() || !inView()) return;
    const dt = previous ? Math.min(now - previous, 80) : 25;
    previous = now;
    const target = progress();
    at = Math.abs(target - at) > .0009 ? at + (target - at) * (1 - Math.exp(-dt / 48)) : target;
    const wanted = Math.round(target * 60);
    if (wanted && !fetching && !loaded.has(wanted) && !failed.has(wanted)) getFrame(wanted);
    const angle = at * 60;
    let nearest = 0;
    for (const index of loaded.keys()) {
      if (Math.abs(index - angle) < Math.abs(nearest - angle)) nearest = index;
    }
    if (nearest !== Number(studio.dataset.frame || 0)) {
      if (!nearest) {
        delete studio.dataset.frame;
      } else {
        let bitmap = decoded.get(nearest);
        if (!bitmap) {
          decoding = true;
          try {
            bitmap = await createImageBitmap(loaded.get(nearest));
          } catch {
            failed.add(nearest);
            loaded.delete(nearest);
            decoding = false;
            wake();
            return;
          }
          decoding = false;
          if (stopped()) { bitmap.close(); return; }
          if (decoded.size >= 3) {
            const [key, old] = decoded.entries().next().value;
            old.close();
            decoded.delete(key);
          }
          decoded.set(nearest, bitmap);
        }
        if (frames.width !== bitmap.width || frames.height !== bitmap.height) {
          frames.width = bitmap.width;
          frames.height = bitmap.height;
        }
        ctx.clearRect(0, 0, frames.width, frames.height);
        ctx.drawImage(bitmap, 0, 0);
        studio.dataset.frame = String(nearest);
      }
      reveal();
    }
    if (at !== progress()) wake();
  }
  window.addEventListener('scroll', wake, {passive:true});
  wake();
  return {wake, retry() { failed.clear(); wake(); }, stop() {
    cancelAnimationFrame(raf);
    controller.abort();
    window.removeEventListener('scroll', wake);
    decoded.forEach(image => image.close());
    frames.width = frames.height = 1;
    delete studio.dataset.frame;
    delete studio.dataset.views;
  }};
}

function reset(reason) {
  generation++;
  viewer?.stop();
  sequence?.stop();
  viewer = sequence = undefined;
  pending = false;
  studio.dataset.mode = 'static';
  studio.dataset.reason = reason;
  reveal();
}
function allowed() {
  return near && layout && !desk.hidden && !document.hidden && !reduced.matches && !navigator.connection?.saveData;
}
async function boot() {
  if (!near || !layout || desk.hidden || document.hidden) return;
  if (!posterReady) loadPoster();
  if (reduced.matches) return reset('reduced-motion');
  if (navigator.connection?.saveData) return reset('save-data');
  if (pending) return;
  pending = true;
  const ticket = ++generation;
  const active = () => ticket === generation;
  function fallback(reason) {
    if (!active() || sequence) return;
    studio.dataset.reason = reason;
    studio.dataset.mode = 'frames';
    viewer?.stop();
    viewer = undefined;
    reveal();
    sequence = makeSequence();
  }
  studio.dataset.mode = 'loading';
  delete studio.dataset.reason;
  try {
    await queue(async () => {
      if (!active()) return;
      if (!allowed()) return reset('deferred');
      const gl = canvas.getContext('webgl2', {alpha:true, antialias:true, powerPreference:'low-power'});
      if (!gl || gl.isContextLost()) return reset('webgl-unavailable');
      const info = gl.getExtension('WEBGL_debug_renderer_info');
      const software = info && /swiftshader|llvmpipe|software rasterizer/i.test(gl.getParameter(info.UNMASKED_RENDERER_WEBGL));
      if (software || (navigator.deviceMemory ?? 8) < 3 || gl.getParameter(gl.MAX_TEXTURE_SIZE) < 4096) {
        return fallback(software ? 'software' : 'limited-gpu');
      }
      const {start} = await import('./viewer-BotN1gVW.js?v=2');
      if (!active()) return;
      if (!allowed()) return reset('deferred');
      const result = await start(canvas, gl, () => layout, progress, {
        active, inView, fallback,
        shown() {
          if (!active() || sequence) return;
          studio.dataset.mode = 'live';
          reveal();
        }
      });
      if (!active() || sequence) return result.stop();
      viewer = result;
      viewer.resize(layout);
    });
  } catch {
    fallback('load-error');
  }
}
function refresh() {
  measure();
  boot();
  if (inView()) { viewer?.wake(); sequence?.wake(); }
}
if ('ResizeObserver' in window && 'IntersectionObserver' in window) {
  section.dataset.backdrop = 'loading';
  section.prepend(studio);
  const resize = new ResizeObserver(measure);
  for (const node of [document.body, section, photo, choices, copy, document.querySelector('.hero')]) resize.observe(node);
  window.addEventListener('pageshow', refresh);
  window.addEventListener('online', () => {
    if (studio.dataset.reason === 'load-error') reset('reconnected');
    else sequence?.retry();
    refresh();
  });
  window.addEventListener('resize', measure, {passive:true});
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  new MutationObserver(() => {
    studio.hidden = desk.hidden;
    if (!desk.hidden) refresh();
  }).observe(desk, {attributeFilter:['hidden']});
  reduced.addEventListener('change', () => reduced.matches ? reset('reduced-motion') : refresh());
  navigator.connection?.addEventListener?.('change', () => navigator.connection.saveData ? reset('save-data') : refresh());
  new IntersectionObserver(([entry]) => {
    near = entry.isIntersecting;
    if (near) boot();
  }, {rootMargin:'480px 0px'}).observe(photo);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    if (visible) refresh();
  }, {rootMargin:'130px 0px'}).observe(photo);
  studio.hidden = desk.hidden;
  measure();
}

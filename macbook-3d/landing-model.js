// Only one heavy scene download at a time, even when both are close to view.
// A failed import must never block the next scene.
window.queueModel = (() => {
  let last = Promise.resolve();
  return load => {
    const next = last.then(load);
    last = next.catch(() => {});
    return next;
  };
})();

(() => {
  const img = document.getElementById("device");
  const stage = document.getElementById("device-stage");
  const viewer = document.getElementById("viewer");
  const reference = document.getElementById("reference");
  reference.src = img.src;

  let fullPhoto;
  function upgradePhoto() {
    if (!viewer.hidden || navigator.connection?.saveData) return;
    if (fullPhoto || !img.dataset.photo || !img.decode) return;
    if (img.getBoundingClientRect().width * devicePixelRatio <= img.naturalWidth) return;
    // A reused image can resolve decode() for the previous preview in Firefox.
    fullPhoto = new Image();
    fullPhoto.src = img.dataset.photo;
    fullPhoto.decode().then(() => { img.src = fullPhoto.src; })
      .catch(() => { fullPhoto = null; });
  }
  function photoOnly() {
    // Give the inline preview a paint before starting a full-size download.
    if (!img.complete) return img.addEventListener("load", photoOnly, {once:true});
    requestAnimationFrame(() => requestAnimationFrame(() => {
      upgradePhoto();
      window.addEventListener("resize", upgradePhoto);
      navigator.connection?.addEventListener?.("change", upgradePhoto);
    }));
  }

  if (!img.dataset.model) return photoOnly();
  const isWindows = img.dataset.model === "windows";
  const family = "model-" + img.dataset.model;
  const deviceName = isWindows ? "ThinkPad" : "MacBook Air";
  viewer.setAttribute("aria-label", deviceName + " 3D");
  const label = () => {
    const lang = document.documentElement.lang || "ru";
    const open = document.getElementById("lid").getAttribute("aria-expanded") === "true";
    return /^zh/i.test(lang) ? (open ? "合上屏幕" : "打开屏幕") : /^en/i.test(lang) ? (open ? "Close lid" : "Open lid") : (open ? "Закрыть крышку" : "Открыть крышку");
  };
  const lid = document.getElementById("lid");
  const canvas = document.getElementById("scene");
  const hero = document.querySelector('.hero');
  const action = hero.querySelector('.actions');
  const setCopyBottom = () => { const t=hero.getBoundingClientRect().top, b=action.getBoundingClientRect().bottom; viewer.style.setProperty('--copy-bottom',`${Math.max(0,b-t+28)}px`); };
  new ResizeObserver(setCopyBottom).observe(hero);new ResizeObserver(setCopyBottom).observe(action);setCopyBottom();
  const inside = e => {
    // The fixed Windows chassis can sit below its original image placeholder.
    // Use the rendered model bounds so the visible laptop remains clickable.
    if(isWindows && canvas.dataset.fitBoundsXY) {
      const [left,top,right,bottom,width,height] = JSON.parse(canvas.dataset.fitBoundsXY);
      const r=canvas.getBoundingClientRect();
      const x=(e.clientX-r.left)*width/r.width, y=(e.clientY-r.top)*height/r.height;
      return x>=left&&x<=right&&y>=top&&y<=bottom;
    }
    const r=img.getBoundingClientRect();
    return e.clientX>=r.left&&e.clientX<=r.right&&e.clientY>=r.top&&e.clientY<=r.bottom;
  };
  canvas.addEventListener('wheel',e=>e.stopImmediatePropagation(),{capture:true,passive:true});
  function syncLabel() { lid.querySelector("span").textContent = label();canvas.setAttribute("aria-label", deviceName + " 3D: " + label()); }
  const obs = new MutationObserver(syncLabel);
  obs.observe(lid, {attributes:true,attributeFilter:["aria-expanded"]});
  obs.observe(document.documentElement,{attributes:true,attributeFilter:["lang"]});
  syncLabel();
  let pointer = null;
  canvas.addEventListener("pointerdown", e => { pointer = {id:e.pointerId,x:e.clientX,y:e.clientY}; });
  canvas.addEventListener("pointercancel", () => {pointer=null;});
  canvas.addEventListener("pointerup", e => {
    if(pointer && pointer.id===e.pointerId && Math.hypot(e.clientX-pointer.x,e.clientY-pointer.y)<8 && viewer.dataset.ready==="true" && (inside(e)||lid.getAttribute("aria-expanded")==="true")) lid.click();
    pointer = null;
  });
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let started = false;
  function start() {
    if (started || reduced.matches || navigator.connection?.saveData) return;
    // Honour the page's WebGL setting even if an OffscreenCanvas could
    // create a context. The canvas sent to the worker must stay unbound.
    const transfer = isWindows && window.Worker && canvas.transferControlToOffscreen;
    const probe = transfer ? document.createElement("canvas") : canvas;
    const gl = probe.getContext("webgl2", {alpha:true, antialias:true, powerPreference:"low-power"});
    if (!gl) return photoOnly();
    if (transfer) gl.getExtension("WEBGL_lose_context")?.loseContext();
    started = true;
    stage.classList.add(family);
    viewer.hidden = false;
    const fail = () => {
      stage.classList.remove("model-ready");
      viewer.hidden = true;
      state.disconnect();
      photoOnly();
    };
    const state = new MutationObserver(() => {
      if (viewer.dataset.failed === "true") return fail();
      // MacBook signals initialization before drawing. Both models publish
      // data-camera only after renderer.render() returns.
      if (viewer.dataset.ready === "true" && canvas.dataset.camera) {
        stage.classList.add("model-ready");
        syncLabel();
        state.disconnect();
        state.observe(viewer, {attributeFilter:["data-failed"]});
      }
    });
    state.observe(viewer, {attributes:true, attributeFilter:["data-ready","data-failed"]});
    state.observe(canvas, {attributes:true, attributeFilter:["data-camera"]});
    canvas.addEventListener("webglcontextlost", fail, {once:true});
    window.queueModel(() => import(isWindows ? "../thinkpad-3d/start.js" : "./model.js"))
      .catch(() => { viewer.dataset.failed = "true"; });
  }
  function whenNear() {
    if (started || navigator.connection?.saveData) return;
    if (reduced.matches) return photoOnly();
    const image = img.getBoundingClientRect();
    if (image.top < innerHeight + 150 && image.bottom > -150 || !("IntersectionObserver" in window)) return start();
    const io = new IntersectionObserver(entries => {
      if (entries.some(e => e.isIntersecting)) { io.disconnect(); start(); }
    }, {rootMargin:"150px"});
    io.observe(img);
  }
  reduced.addEventListener("change", whenNear);
  navigator.connection?.addEventListener?.("change", whenNear);
  whenNear();
})();

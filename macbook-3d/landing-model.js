(() => {
  const img = document.getElementById("device");
  const stage = document.getElementById("device-stage");
  const viewer = document.getElementById("viewer");
  const platform = navigator.userAgentData?.platform || navigator.platform;
  // An explicit preview link selects Windows without spoofing the user's OS.
  const preview = new URLSearchParams(location.search).getAll("platform");
  const forceWindows = preview.length === 1 && preview[0] === "windows";
  const isApple = !forceWindows && /^(Mac|iPhone|iPad|iPod)/i.test(platform);
  // Preserve platform images; use the existing Apple model or the original Windows ThinkPad.
  img.src = isApple ? "mac.webp" : "pc.webp";
  const isIPad = /iPad/i.test(navigator.userAgent) || (/Mac/i.test(platform) && navigator.maxTouchPoints > 1);
  const isWindows = forceWindows || (/^Win/i.test(platform) && !/Windows Phone/i.test(navigator.userAgent));
  if (!isWindows && (!/^(Mac|iPhone)/i.test(platform) || isIPad)) return;
  const family = isWindows ? "model-windows" : "model-apple";
  // Reserve Windows model height before first paint, not when the lid opens.
  if (isWindows) stage.classList.add(family);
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
  const start = () => {
    stage.classList.add(family);
    viewer.hidden = false;
    const state = new MutationObserver(() => {
      if(viewer.dataset.failed === "true") {stage.classList.remove("model-ready",family);viewer.hidden=true;state.disconnect();}
      else if(viewer.dataset.ready === "true") {stage.classList.add("model-ready");syncLabel();}
    });
    state.observe(viewer, {attributes:true,attributeFilter:["data-ready","data-failed"]});
    import(isWindows ? "../thinkpad-3d/model.js" : "./model.js").catch(() => {viewer.dataset.failed="true";});
  };
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(entries => {if(entries.some(e=>e.isIntersecting)){io.disconnect();start();}}, {rootMargin:"150px"});
    io.observe(img);
  } else start();
})();

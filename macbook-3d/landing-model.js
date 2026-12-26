(() => {
  const img = document.getElementById("device");
  const stage = document.getElementById("device-stage");
  const viewer = document.getElementById("viewer");
  const platform = navigator.userAgentData?.platform || navigator.platform;
  const isApple = /^(Mac|iPhone|iPad|iPod)/i.test(platform);
  // Preserve the prior image selection; only Mac and iPhone get the interactive model.
  img.src = isApple ? "mac.webp" : "pc.webp";
  const isIPad = /iPad/i.test(navigator.userAgent) || (/Mac/i.test(platform) && navigator.maxTouchPoints > 1);
  if (!/^(Mac|iPhone)/i.test(platform) || isIPad) return;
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
  const inside = e => {const r=img.getBoundingClientRect();return e.clientX>=r.left&&e.clientX<=r.right&&e.clientY>=r.top&&e.clientY<=r.bottom;};
  canvas.addEventListener('wheel',e=>e.stopImmediatePropagation(),{capture:true,passive:true});
  function syncLabel() { lid.querySelector("span").textContent = label();canvas.setAttribute("aria-label", "MacBook Air 3D: " + label()); }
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
    stage.classList.add("model-apple");
    viewer.hidden = false;
    const state = new MutationObserver(() => {
      if(viewer.dataset.failed === "true") {stage.classList.remove("model-ready","model-apple");viewer.hidden=true;state.disconnect();}
      else if(viewer.dataset.ready === "true") {stage.classList.add("model-ready");syncLabel();}
    });
    state.observe(viewer, {attributes:true,attributeFilter:["data-ready","data-failed"]});
    import("./model.js").catch(() => {viewer.dataset.failed="true";});
  };
  if ("IntersectionObserver" in window) {
    const io = new IntersectionObserver(entries => {if(entries.some(e=>e.isIntersecting)){io.disconnect();start();}}, {rootMargin:"150px"});
    io.observe(img);
  } else start();
})();

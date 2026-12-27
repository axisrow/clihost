// DOM side of the ThinkPad viewer. Never transfer a canvas that already has
// a context. Retain the local renderer for browsers without worker WebGL.
const canvas = document.getElementById("scene");
const viewer = document.getElementById("viewer");
const lid = document.getElementById("lid");
const device = document.getElementById("device");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const listeners = new AbortController();
const options = {signal:listeners.signal};
let worker, resizeObserver, stopped=false;

function fail() {
  stopped=true;
  listeners.abort();
  resizeObserver?.disconnect();
  worker?.terminate();
  viewer.dataset.failed="true";
}
function present(status) {
  if(stopped)return;
  Object.assign(canvas.dataset,status);
  if(viewer.dataset.ready!=="true") viewer.dataset.ready="true";
}
function measure() {
  const box=viewer.getBoundingClientRect(), image=device.getBoundingClientRect();
  return {width:viewer.clientWidth,height:viewer.clientHeight,dpr:devicePixelRatio,
    device:{width:image.width,height:image.height,top:image.top-box.top},reduced:reduced.matches};
}
function bind(view,initial) {
  if(stopped)return;
  let previous=JSON.stringify(initial);
  function resize() {
    const next=measure();
    if(next.width<=1 || next.height<=1)return;
    const signature=JSON.stringify(next);
    if(signature===previous)return;
    previous=signature;
    view.resize(next);
  }
  resizeObserver=new ResizeObserver(resize);
  resizeObserver.observe(viewer);
  resizeObserver.observe(device);
  window.addEventListener("resize",resize,options);
  reduced.addEventListener("change",resize,options);
  resize();
  lid.addEventListener("click",()=>{
    const open=lid.getAttribute("aria-expanded")!=="true";
    lid.setAttribute("aria-expanded",String(open));
    view.toggle(open);
  },options);
  viewer.addEventListener("keydown",event=>{
    if(event.altKey||event.ctrlKey||event.metaKey||event.target instanceof HTMLButtonElement)return;
    if(["Enter"," ","l"].includes(event.key)){if(!event.repeat)lid.click();event.preventDefault();}
  },options);
}
async function local() {
  if(!canvas.getContext("webgl2",{alpha:true,antialias:true,powerPreference:"low-power"}))return fail();
  const {createLaptop,attach}=await import("./model.js?v=3");
  const source=await createLaptop();
  // Give pending input a turn before setting up the WebGL renderer.
  await (globalThis.scheduler?.yield?.() ?? new Promise(resolve=>setTimeout(resolve,0)));
  const initial=measure();
  bind(attach(canvas,canvas,source,initial,present,fail),initial);
}
function connectInput() {
  // OrbitControls still handles the gestures. DOM pointer capture stays here.
  const active=new Set();
  for(const type of ["pointerdown","pointermove","pointerup","pointercancel"]){
    canvas.addEventListener(type,event=>{
      const {pointerId,pointerType,button,clientX,clientY,pageX,pageY,ctrlKey,metaKey,shiftKey}=event;
      if(type==="pointerdown"){
        active.add(pointerId);
        canvas.setPointerCapture(pointerId);
      }
      if(!active.has(pointerId))return;
      if(type==="pointerup"||type==="pointercancel")active.delete(pointerId);
      worker.postMessage({type:"pointer",event:{type,pointerId,pointerType,button,clientX,clientY,pageX,pageY,ctrlKey,metaKey,shiftKey}});
    },options);
  }
  canvas.addEventListener("contextmenu",event=>event.preventDefault(),options);
}
async function start() {
  if(!window.Worker||!canvas.transferControlToOffscreen)return local();
  let transferred=false;
  try {
    worker=new Worker(new URL("./worker.js",import.meta.url),{type:"module",name:"ThinkPad"});
    await new Promise((resolve,reject)=>{
      worker.onerror=()=>{if(transferred){fail();resolve();}else reject();};
      worker.onmessage=({data})=>{
        if(data.type==="local")return reject();
        if(data.type==="failed"){fail();resolve();return;}
        if(data.type==="prepared"){
          const initial=measure();
          try {
            const surface=canvas.transferControlToOffscreen();
            transferred=true;
            worker.postMessage({type:"attach",surface,initial},[surface]);
          } catch(error) {reject(error);return;}
          connectInput();
          bind({
            resize:size=>worker.postMessage({type:"resize",size}),
            toggle:open=>worker.postMessage({type:"toggle",open})
          },initial);
          resolve();
        } else if(data.type==="frame")present(data.status);
      };
    });
  } catch {
    worker?.terminate();
    if(transferred)return fail();
    return local();
  }
}
await start().catch(fail);

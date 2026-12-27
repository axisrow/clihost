// Probe the worker before taking ownership of the page's canvas. A browser
// can have working WebGL on the page but no support in a module worker.
function supported() {
  if(!self.OffscreenCanvas||!self.createImageBitmap||!self.Path2D||!self.requestAnimationFrame)return false;
  if(!new OffscreenCanvas(2,2).getContext("2d"))return false;
  const gl=new OffscreenCanvas(2,2).getContext("webgl2",{powerPreference:"low-power"});
  gl?.getExtension("WEBGL_lose_context")?.loseContext();
  return !!gl;
}
async function prepare() {
  if(!supported())return postMessage({type:"local"});
  const {createLaptop,attach}=await import("./model.js?v=3");
  const source=await createLaptop();
  // Minimal event surface for the bundled OrbitControls. Pointer capture
  // is done by the real canvas on the DOM side.
  const input=Object.assign(new EventTarget(),{style:{},setPointerCapture(){},releasePointerCapture(){}});
  input.ownerDocument=input;
  const size=box=>{input.clientWidth=box.width;input.clientHeight=box.height;};
  let view;
  self.onmessage=({data})=>{
    if(data.type==="attach"){
      size(data.initial);
      view=attach(data.surface,input,source,data.initial,
        status=>postMessage({type:"frame",status}),()=>postMessage({type:"failed"}));
    } else if(data.type==="resize"){
      size(data.size);
      view.resize(data.size);
    } else if(data.type==="toggle"){
      view.toggle(data.open);
    } else if(data.type==="pointer"){
      const {type,...fields}=data.event;
      input.dispatchEvent(Object.assign(new Event(type),fields));
    }
  };
  postMessage({type:"prepared"});
}
prepare().catch(()=>postMessage({type:"local"}));

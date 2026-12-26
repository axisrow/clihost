/* Landing adapter for the owner's exact procedural ThinkPad model and its original shader.
 * The original model is in source-model.js; no geometry or finish is recreated here.
 */
import {f8,f4,gp,p6,mm,z,t3} from "./source-model.js";
const canvas = document.getElementById("scene");
const viewer = document.getElementById("viewer");
const lid = document.getElementById("lid");
const device = document.getElementById("device");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
try {
  const renderer = new f4({canvas,alpha:true,antialias:true,powerPreference:"low-power"});
  const source = await f8();
  const camera = new gp(12,1,1,5000);
  const control = new p6(camera,canvas);
  const distance = 2098;
  const target = new z(0,8.35,0);
  camera.position.setFromSpherical(new mm(distance,t3(90-23.497),t3(-18.935))).add(target);
  camera.lookAt(target);
  control.target.copy(target);
  control.enableZoom=false;
  control.enablePan=false;
  control.enableDamping=true;
  control.dampingFactor=.15;
  control.minPolarAngle=t3(6);
  control.maxPolarAngle=t3(174);
  control.rotateSpeed=.75;
  control.autoRotate=false;
  control.update();
  let angle=0,desired=0,startAngle=0,started=0,duration=0,frame=0,dragging=false,initialized=false;
  let width=1,height=1,anchor=.65,worldWidth=435,anchors=[];
  function projection() {
    // Camera distance, target, FOV and scale are independent of lid angle.
    // Only the projection's vertical framing follows the opening lid smoothly,
    // keeping the exact geometry visible without moving the page or text.
    camera.aspect=width/height;
    camera.fov=360/Math.PI*Math.atan((worldWidth/camera.aspect)/(2*distance));
    camera.near=distance-500;
    camera.far=distance+600;
    camera.updateProjectionMatrix();
    camera.projectionMatrix.elements[8]=0;
    camera.projectionMatrix.elements[9]=2*anchor-1;
    camera.projectionMatrixInverse.copy(camera.projectionMatrix).invert();
  }
  function fitAnchors(preferred) {
    // At fixed scale compute one safe vertical anchor per sampled opening angle.
    // The closed pose keeps the original photo's placement; the opened lid can
    // use the pre-reserved space below it without changing page geometry.
    const corners = new z(), padding=16, entries=[];
    anchor=.5;
    projection();
    camera.updateMatrixWorld(true);
    for(let testAngle=0;testAngle<=108;testAngle+=6) {
      let minY=Infinity,maxY=-Infinity;
      source.laptop.open(testAngle);
      source.laptop.model.updateMatrixWorld(true);
      source.laptop.model.traverse(mesh=>{
        if(!mesh.isMesh) return;
        const geom=mesh.geometry;
        if(!geom.boundingBox) geom.computeBoundingBox();
        const {min,max}=geom.boundingBox;
        for(const x of [min.x,max.x]) for(const y of [min.y,max.y]) for(const zz of [min.z,max.z]) {
          corners.set(x,y,zz).applyMatrix4(mesh.matrixWorld).project(camera);
          const pixel=(1-corners.y)*height/2;
          minY=Math.min(minY,pixel);maxY=Math.max(maxY,pixel);
        }
      });
      const low=padding-minY,high=height-padding-maxY;
      const preferredOffset=preferred*height-height/2;
      const offset=low<=high?Math.max(low,Math.min(high,preferredOffset)):(low+high)/2;
      entries.push({anchor:.5+offset/height,bounds:[minY+offset,maxY+offset,height,low<=high]});
    }
    source.laptop.open(angle);
    anchors=entries;
    canvas.dataset.fitAll=String(entries.every(e=>e.bounds[3]));
  }
  function frameAnchor() {
    const i=Math.max(0,Math.min(anchors.length-1,angle/6)),lo=Math.floor(i),hi=Math.min(lo+1,anchors.length-1),t=i-lo;
    if(anchors[lo]) {
      anchor=anchors[lo].anchor+(anchors[hi].anchor-anchors[lo].anchor)*t;
      canvas.dataset.fitBounds=JSON.stringify(anchors[lo].bounds);
    }
  }
  function resize() {
    width=Math.max(1,viewer.clientWidth);
    height=Math.max(1,viewer.clientHeight);
    const vr=viewer.getBoundingClientRect(),ir=device.getBoundingClientRect();
    worldWidth=390*width/Math.max(1,ir.width);
    fitAnchors((ir.top-vr.top+ir.height*.52)/height);frameAnchor();
    renderer.setPixelRatio(Math.min(2,Math.max(1,devicePixelRatio),Math.sqrt(3.6e6/(width*height))));
    renderer.setSize(width,height,false);
    projection();
    schedule();
  }
  function schedule(){if(!frame) frame=requestAnimationFrame(render);}
  function render(now) {
    frame=0;
    if(duration){
      const t=reduced.matches?1:Math.min(1,(now-started)/duration);
      const eased=t<.5?4*t*t*t:1-4*(1-t)*(1-t)*(1-t);
      angle=startAngle+(desired-startAngle)*eased;
      if(t>=1){angle=desired;duration=0;}
    }
    const moving=control.update();
    frameAnchor();projection();
    source.set(angle,camera.position,0);
    renderer.render(source.scene,camera);
    canvas.dataset.modelLid=String(angle/108);
    canvas.dataset.camera=JSON.stringify([camera.position.x,camera.position.y,camera.position.z,camera.fov,control.target.x,control.target.y,control.target.z]);
    canvas.dataset.modelAngle=String(angle);
    canvas.dataset.scale=String(worldWidth);
    if(!initialized){initialized=true;viewer.dataset.ready="true";}
    if(duration||dragging||moving) schedule();
  }
  function toggle() {
    const next=desired===0?108:0;
    startAngle=angle;desired=next;started=performance.now();duration=reduced.matches?1:Math.max(250,980*Math.abs(desired-startAngle)/108);
    lid.setAttribute("aria-expanded",String(desired>0));
    schedule();
  }
  lid.addEventListener("click",toggle);
  viewer.addEventListener("keydown",event=>{
    if(event.altKey||event.ctrlKey||event.metaKey||event.target instanceof HTMLButtonElement)return;
    if(["Enter"," ","l"].includes(event.key)){if(!event.repeat)lid.click();event.preventDefault();}
  });
  control.addEventListener("start",()=>{dragging=true;schedule();});
  control.addEventListener("end",()=>{dragging=false;schedule();});
  control.addEventListener("change",schedule);
  canvas.addEventListener("webglcontextlost",event=>{event.preventDefault();viewer.dataset.failed="true";});
  new ResizeObserver(resize).observe(viewer);
  new ResizeObserver(resize).observe(device);
  window.addEventListener("resize",resize);
  reduced.addEventListener("change",schedule);
  resize();
} catch(error) {
  console.error("ThinkPad model failed",error);
  viewer.dataset.failed="true";
}

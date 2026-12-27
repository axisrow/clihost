/* Landing adapter for the owner's exact procedural ThinkPad model and its original shader.
 * The original model is in source-model.js; no geometry or finish is recreated here.
 */
import {f8,f4,gp,p6,mm,z,t3} from "./source-model.js?v=2";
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
  // A landing drag ends at pointer-up; no residual orbit while scrolling
  // or while the lid animation is running.
  control.enableDamping=false;
  // This landing is an opening interaction, not the unrestricted 360° source viewer.
  // These orbit limits were measured against the exact closed/open geometry at the
  // fixed landing scale; they prevent an unfit orientation without zooming out.
  control.minAzimuthAngle=t3(-33);
  control.maxAzimuthAngle=t3(33);
  control.minPolarAngle=t3(62);
  control.maxPolarAngle=t3(82);
  control.rotateSpeed=.75;
  control.autoRotate=false;
  control.update();
  let angle=0,desired=0,startAngle=0,started=0,duration=0,frame=0,dragging=false,initialized=false;
  let width=1,height=1,anchorX=.5,anchorY=.65,preferredY=.65,worldWidth=435,anchors=[];
  const step=3,point=new z(),samples=[],framedPosition=new z(),framedRotation=camera.quaternion.clone();
  let framingDirty=true;
  // Cache world-space bounding-box corners once for each lid angle. Orbit
  // changes only their projection; it never modifies the original geometry.
  for(let sampleAngle=0;sampleAngle<=108;sampleAngle+=step) {
    source.laptop.open(sampleAngle);
    source.laptop.model.updateMatrixWorld(true);
    const points=[];
    source.laptop.model.traverse(mesh=>{
      if(!mesh.isMesh) return;
      const geom=mesh.geometry;
      if(!geom.boundingBox) geom.computeBoundingBox();
      const {min,max}=geom.boundingBox;
      for(const x of [min.x,max.x]) for(const y of [min.y,max.y]) for(const zz of [min.z,max.z]) {
        point.set(x,y,zz).applyMatrix4(mesh.matrixWorld);
        points.push(point.x,point.y,point.z);
      }
    });
    samples.push(new Float64Array(points));
  }
  source.laptop.open(0);
  function projection() {
    // Camera distance, target, FOV and scale are independent of lid angle.
    // Projection framing can change with orbit/viewport, never with lid angle.
    // The stationary chassis therefore remains at one screen position.
    camera.aspect=width/height;
    camera.fov=360/Math.PI*Math.atan((worldWidth/camera.aspect)/(2*distance));
    camera.near=distance-500;
    camera.far=distance+600;
    camera.updateProjectionMatrix();
    camera.projectionMatrix.elements[8]=1-2*anchorX;
    camera.projectionMatrix.elements[9]=2*anchorY-1;
    camera.projectionMatrixInverse.copy(camera.projectionMatrix).invert();
  }
  function fitAnchors() {
    // Reproject cached geometry under the ACTUAL orbit camera, not just the
    // initial camera or viewport. FOV and distance remain fixed.
    const corners=new z(),padding=Math.min(16,width*.01,height*.01),entries=[];
    let lowX=-Infinity,highX=Infinity,lowY=-Infinity,highY=Infinity;
    anchorX=anchorY=.5;
    projection();
    camera.updateMatrixWorld(true);
    for(const points of samples) {
      let minX=Infinity,maxX=-Infinity,minY=Infinity,maxY=-Infinity;
      for(let i=0;i<points.length;i+=3) {
        corners.set(points[i],points[i+1],points[i+2]).project(camera);
        const x=(1+corners.x)*width/2,y=(1-corners.y)*height/2;
        minX=Math.min(minX,x);maxX=Math.max(maxX,x);
        minY=Math.min(minY,y);maxY=Math.max(maxY,y);
      }
      // Intersect the permitted offsets for every lid angle, not just this frame.
      lowX=Math.max(lowX,padding-minX);highX=Math.min(highX,width-padding-maxX);
      lowY=Math.max(lowY,padding-minY);highY=Math.min(highY,height-padding-maxY);
      entries.push({minX,minY,maxX,maxY});
    }
    const fit=lowX<=highX&&lowY<=highY;
    canvas.dataset.fitAll=String(fit);
    if(!fit) {
      // Do not conceal a conflicting viewport/orbit by clipping or zooming.
      console.warn("ThinkPad fixed framing cannot fit the full lid sweep");
      viewer.dataset.failed="true";
      return false;
    }
    const preferredOffset=preferredY*height-height/2;
    const dx=Math.max(lowX,Math.min(highX,0));
    const dy=Math.max(lowY,Math.min(highY,preferredOffset));
    anchorX=.5+dx/width;anchorY=.5+dy/height;
    anchors=entries.map(({minX,minY,maxX,maxY})=>({
      bounds:[minY+dy,maxY+dy,height,true],
      boundsXY:[minX+dx,minY+dy,maxX+dx,maxY+dy,width,height,true]}));
    framedPosition.copy(camera.position);framedRotation.copy(camera.quaternion);
    framingDirty=false;
    return true;
  }
  function frameAnchor() {
    // Per-angle bounds remain diagnostic; projection offsets stay fixed.
    const lo=Math.max(0,Math.min(anchors.length-1,Math.floor(angle/step)));
    if(anchors[lo]) {
      canvas.dataset.fitBounds=JSON.stringify(anchors[lo].bounds);
      canvas.dataset.fitBoundsXY=JSON.stringify(anchors[lo].boundsXY);
    }
  }
  function resize() {
    // A snapshot or a temporarily collapsed layout can report 0–1 px.
    // Wait for the next resize before evaluating the fixed camera fit.
    if(viewer.clientWidth<=1 || viewer.clientHeight<=1) return;
    width=viewer.clientWidth;
    height=viewer.clientHeight;
    const vr=viewer.getBoundingClientRect(),ir=device.getBoundingClientRect();
    // The full-size desktop composition is unchanged. Narrowed desktop
    // windows use the same max 89%-width ratio rather than a larger model.
    worldWidth=390*width/Math.max(1,Math.min(ir.width,width*.89));
    preferredY=(ir.top-vr.top+ir.height*.52)/height;
    framingDirty=true;if(!fitAnchors())return;frameAnchor();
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
    if((framingDirty||!camera.position.equals(framedPosition)||!camera.quaternion.equals(framedRotation))&&!fitAnchors())return;
    frameAnchor();projection();
    source.set(angle,camera.position,0);
    renderer.render(source.scene,camera);
    canvas.dataset.modelLid=String(angle/108);
    canvas.dataset.camera=JSON.stringify([camera.position.x,camera.position.y,camera.position.z,camera.fov,control.target.x,control.target.y,control.target.z]);
    canvas.dataset.modelAngle=String(angle);
    canvas.dataset.scale=String(worldWidth);
    canvas.dataset.projection=JSON.stringify([camera.projectionMatrix.elements[8],camera.projectionMatrix.elements[9]]);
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

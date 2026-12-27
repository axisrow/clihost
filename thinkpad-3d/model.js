/* Landing adapter for the owner's exact procedural ThinkPad model and its original shader.
 * The original model is in source-model.js; no geometry or finish is recreated here.
 */
import {f8,f4,gp,p6,mm,z,t3} from "./source-model.js?v=3";
export {f8 as createLaptop};
export function attach(canvas, input, source, initial, present, failed) {
  const status = {};
  const renderer = new f4({canvas,alpha:true,antialias:true,powerPreference:"low-power"});
  const gl = renderer.getContext();
  let stopped=false, reduced=initial.reduced, pending=null, dirty=false;
  function fail() {
    if(stopped)return;
    stopped=true;
    cancelAnimationFrame(frame);
    failed();
  }
  const camera = new gp(12,1,1,5000);
  const control = new p6(camera,input);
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
  let angle=0,desired=0,startAngle=0,started=0,duration=0,frame=0,dragging=false;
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
    status.fitAll=String(fit);
    if(!fit) {
      // Do not conceal a conflicting viewport/orbit by clipping or zooming.
      console.warn("ThinkPad fixed framing cannot fit the full lid sweep");
      fail();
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
      status.fitBounds=JSON.stringify(anchors[lo].bounds);
      status.fitBoundsXY=JSON.stringify(anchors[lo].boundsXY);
    }
  }
  function resize(size) {
    if(stopped || size.width<=1 || size.height<=1)return;
    // A resize invalidates the previous drawing buffer.
    if(pending){gl.deleteSync(pending);pending=null;}
    reduced=size.reduced;
    width=size.width;
    height=size.height;
    const ir=size.device;
    // The full-size desktop composition is unchanged. Narrowed desktop
    // windows use the same max 89%-width ratio rather than a larger model.
    worldWidth=390*width/Math.max(1,Math.min(ir.width,width*.89));
    preferredY=(ir.top+ir.height*.52)/height;
    framingDirty=true;if(!fitAnchors())return;frameAnchor();
    const scale=Math.min(2,Math.max(1,size.dpr),Math.sqrt(3.6e6/(width*height)));
    renderer.setDrawingBufferSize(width,height,scale);
    projection();
    schedule();
  }
  function request(){if(!frame && !stopped) frame=requestAnimationFrame(render);}
  function schedule(){dirty=true;request();}
  function render(now) {
    frame=0;
    if(stopped || gl.isContextLost())return fail();
    // Keep at most one draw in flight. Poll without blocking and publish
    // camera/lid metadata only for the frame the GPU actually completed.
    if(pending){
      const state=gl.clientWaitSync(pending,0,0);
      if(state===gl.TIMEOUT_EXPIRED){request();return;}
      gl.deleteSync(pending);
      pending=null;
      if(state===gl.WAIT_FAILED)return fail();
      present(status);
    }
    if(!dirty)return;
    dirty=false;
    if(duration){
      const t=reduced?1:Math.min(1,(now-started)/duration);
      const eased=t<.5?4*t*t*t:1-4*(1-t)*(1-t)*(1-t);
      angle=startAngle+(desired-startAngle)*eased;
      if(t>=1){angle=desired;duration=0;}
    }
    const moving=control.update();
    if((framingDirty||!camera.position.equals(framedPosition)||!camera.quaternion.equals(framedRotation))&&!fitAnchors())return;
    frameAnchor();projection();
    source.set(angle,camera.position,0);
    renderer.render(source.scene,camera);
    status.modelLid=String(angle/108);
    status.camera=JSON.stringify([camera.position.x,camera.position.y,camera.position.z,camera.fov,control.target.x,control.target.y,control.target.z]);
    status.modelAngle=String(angle);
    status.scale=String(worldWidth);
    status.projection=JSON.stringify([camera.projectionMatrix.elements[8],camera.projectionMatrix.elements[9]]);
    pending=gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE,0);
    if(!pending)return fail();
    gl.flush();
    if(duration||dragging||moving)dirty=true;
    request();
  }
  function toggle(open) {
    startAngle=angle;desired=open?108:0;started=performance.now();duration=reduced?1:Math.max(250,980*Math.abs(desired-startAngle)/108);
    schedule();
  }
  control.addEventListener("start",()=>{dragging=true;schedule();});
  control.addEventListener("end",()=>{dragging=false;schedule();});
  control.addEventListener("change",schedule);
  canvas.addEventListener("webglcontextlost",event=>{event.preventDefault();fail();});
  resize(initial);
  return {resize,toggle};
}

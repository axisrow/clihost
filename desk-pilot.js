// Deterministic demo, no API requests and no endless animation.
(() => {
  const demo = document.getElementById('desk-output');
  const tabs = document.querySelector('.choices');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  let visible = false, running = false, timers = [];
  const set = n => {demo.dataset.step=String(n);};
  const stop = reset => {timers.forEach(clearTimeout);timers=[];running=false;if(reset)set(0);};
  function play() {
    if(!visible || demo.hidden || document.hidden || running || demo.dataset.step==='4') return;
    if(reduced.matches){set(4);return;}
    running=true;set(0);
    [[500,1],[1400,2],[2350,3],[5770,4]].forEach(([ms,step])=>timers.push(setTimeout(()=>{if(!visible||demo.hidden||document.hidden){stop(true);return;}set(step);if(step===4){running=false;timers=[];}},ms)));
  }
  if('IntersectionObserver' in window){new IntersectionObserver(([e])=>{visible=e.intersectionRatio>=.45;if(visible)play();else if(running)stop(true);},{threshold:.45}).observe(demo);}else{visible=true;play();}
  tabs.addEventListener('click',()=>{if(demo.hidden){stop(true);return;}play();});
  document.addEventListener('visibilitychange',()=>{if(document.hidden&&running)stop(true);else if(!document.hidden)play();});
  reduced.addEventListener('change',()=>{if(reduced.matches){stop(false);set(4);}});
})();

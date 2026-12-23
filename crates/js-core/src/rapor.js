(()=>{
const $=(s,k=document)=>[...k.querySelectorAll(s)],kok=document.documentElement;
const sakin=matchMedia('(prefers-reduced-motion:reduce)').matches;
if(!sakin&&'IntersectionObserver'in window)kok.classList.add('h');

// baslik harf harf yukselir
const bas=document.querySelector('.ilk h1');
if(!sakin&&bas){const m=bas.textContent;bas.setAttribute('aria-label',m);bas.textContent='';let n=0;
m.split(/( )/).forEach(k=>{const s=document.createElement('span');s.setAttribute('aria-hidden','true');s.style.animation='none';
[...k].forEach(c=>{const h=document.createElement('span');h.textContent=c;h.style.animationDelay=(.1+n++*.028)+'s';s.append(h)});bas.append(s)});}

// ekrana girince belirme
if(kok.classList.contains('h')){
const io=new IntersectionObserver(l=>{let i=0;l.forEach(e=>{if(!e.isIntersecting)return;
e.target.style.setProperty('--d',Math.min(i++*.05,.4)+'s');e.target.classList.add('a');io.unobserve(e.target)})},{rootMargin:'0px 0px -6% 0px'});
$('.cumle,.dizin li,.grupadi,.dosya>.karar,.dosya>h2,.dosya>dl,.madde,.listeler>*').forEach(e=>{e.classList.add('g');io.observe(e)});
$('.kod').forEach(e=>io.observe(e));}

// arama
const ara=document.getElementById('ara'),say=document.querySelector('.say');let bek,depo;
const kucuk=e=>e.textContent.toLocaleLowerCase('tr');
function suz(){const q=ara.value.trim().toLocaleLowerCase('tr');
depo=depo||[...$('table.liste tbody tr'),...$('.dosya'),...$('.dizin li')].map(e=>[e,kucuk(e)]);
let n=0;depo.forEach(([e,m])=>{const v=!q||m.includes(q);e.hidden=!v;e.style.display=v?'':'none';if(q&&v&&!e.closest('.dizin'))n++});
$('.dizin').forEach(d=>{const v=[...d.children].some(e=>!e.hidden);d.style.display=v?'':'none';if(d.previousElementSibling)d.previousElementSibling.style.display=v?'':'none'});
$('.listeler details').forEach(d=>{if(q)d.open=[...d.querySelectorAll('tbody tr')].some(e=>!e.hidden)});
if(!q)$('.listeler details').forEach(d=>d.open=false);
say.textContent=q?(n?n+' eşleşme':'Eşleşme yok'):'';}
ara.addEventListener('input',()=>{clearTimeout(bek);bek=setTimeout(suz,140)});
addEventListener('keydown',e=>{if(e.key==='Escape'&&document.activeElement===ara){ara.value='';suz();ara.blur()}});
const hep=document.getElementById('hepsi');
if(hep)hep.addEventListener('click',()=>{const v=hep.dataset.v!=='1';$('details.oge').forEach(d=>d.open=v);hep.dataset.v=v?'1':'';hep.textContent=v?'Kodları kapat':'Kodları aç'});
addEventListener('beforeprint',()=>$('details').forEach(d=>d.open=true));

// tekerlek: kritik sonumlu yay (programdakiyle ayni)
let kalan=0,hiz=0,son=0,suruyor=false,yer=0;
function kay(t){const dt=Math.min((t-son)/1000,.05);son=t;const w=13,j=hiz+w*kalan,e=Math.exp(-w*dt),o=kalan;
kalan=(o+j*dt)*e;hiz=(hiz-w*j*dt)*e;yer+=o-kalan;
const enc=kok.scrollHeight-innerHeight;yer=Math.max(0,Math.min(enc,yer));scrollTo({top:yer,behavior:'instant'});
if(Math.abs(kalan)<.4&&Math.abs(hiz)<14||yer<=0&&kalan<0||yer>=enc&&kalan>0){kalan=hiz=0;suruyor=false;return}requestAnimationFrame(kay)}
function it(d){if(d*kalan<0)kalan=hiz=0;kalan+=d;if(!suruyor){suruyor=true;yer=scrollY;son=performance.now();requestAnimationFrame(kay)}}
if(!sakin)addEventListener('wheel',e=>{if(e.ctrlKey||e.shiftKey||e.defaultPrevented||Math.abs(e.deltaX)>Math.abs(e.deltaY))return;
const d=e.deltaY*(e.deltaMode===1?34:e.deltaMode===2?innerHeight:1);
if(e.deltaMode===0&&Math.abs(d)<50&&!suruyor)return;
for(let k=e.target;k&&k!==document.body;k=k.parentElement){if(k.scrollHeight>k.clientHeight+1&&/auto|scroll/.test(getComputedStyle(k).overflowY)&&(d>0?k.scrollTop+k.clientHeight<k.scrollHeight-1:k.scrollTop>0))return}
e.preventDefault();it(d)},{passive:false});
function git(el){if(!el)return;for(let p=el;p;p=p.parentElement)if(p.tagName==='DETAILS')p.open=true;
kalan=hiz=0;
requestAnimationFrame(()=>{const satir=el.classList.contains('l'),kutu=el.closest('.kod');
if(satir&&kutu)kutu.scrollTop=el.offsetTop-kutu.offsetTop-kutu.clientHeight/2;
const h=()=>{const r=(satir&&kutu?kutu:el).getBoundingClientRect();return r.top-(satir?Math.max(80,(innerHeight-r.height)/2):el.classList.contains('dosya')?-innerHeight*.06:90)};
if(sakin){scrollBy(0,h());return}
// uzak hedefte yolun yalnizca son bolumu gosterilir
const f=h(),az=innerHeight*2.2;if(Math.abs(f)>az)scrollTo({top:scrollY+f-Math.sign(f)*az,behavior:'instant'});it(h())})}
addEventListener('click',e=>{const a=e.target.closest('a[href^="#"]');if(!a)return;e.preventDefault();const id=a.getAttribute('href').slice(1);
if(location.hash.slice(1)!==id)history.pushState(null,'','#'+id);const el=document.getElementById(id);git(el);
if(el&&el.classList.contains('l')&&el.animate&&!sakin)el.animate([{boxShadow:'inset 4px 0 #fff,inset 0 0 0 99px #ffffff2e'},{boxShadow:'inset 4px 0 #fff0,inset 0 0 0 99px #ffffff00'}],{duration:1900,delay:350,fill:'backwards',easing:'ease-out'})});
addEventListener('popstate',()=>git(document.getElementById(location.hash.slice(1))||document.querySelector('.ilk')));
if(location.hash)git(document.getElementById(location.hash.slice(1)));

// halka
const c=document.getElementById('halka'),kod=document.getElementById('golge');
const gl=c&&kod&&c.getContext('webgl',{alpha:false,antialias:false,powerPreference:'low-power'});
function yok(){kok.classList.add('halkasiz');if(c)c.remove()}
if(!gl){yok();return}
const p=gl.createProgram(),ek=(t,k)=>{const s=gl.createShader(t);gl.shaderSource(s,k);gl.compileShader(s);gl.attachShader(p,s)};
ek(gl.VERTEX_SHADER,'attribute vec2 a;void main(){gl_Position=vec4(a,0.,1.);}');
ek(gl.FRAGMENT_SHADER,'precision highp float;\n#define renk_cikis gl_FragColor\n'+kod.textContent);
gl.linkProgram(p);if(!gl.getProgramParameter(p,gl.LINK_STATUS)){yok();return}
gl.useProgram(p);gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,3,-1,-1,3]),gl.STATIC_DRAW);
gl.enableVertexAttribArray(0);gl.bindAttribLocation(p,0,'a');gl.vertexAttribPointer(gl.getAttribLocation(p,'a'),2,gl.FLOAT,false,0,0);
const u={};'R S T X G M E I Y Q F W A B D'.split(' ').forEach(n=>u[n]=gl.getUniformLocation(p,n));
const pal={n:[.42,.44,.48,.10,.11,.13,.86,.88,.92],k:[.94,.01,.08,.25,0,.07,1,.20,.10],t:[0,.66,.34,0,.17,.13,.16,1,.55],y:[.98,.34,0,.27,.07,0,1,.58,.06],s:[.97,.66,0,.24,.14,0,1,.85,.12]};
const renk=pal[c.dataset.r]||pal.n;
let olcek=1,z=3,ot=0,yay=sakin?9:0,pp=Math.min(1,scrollY/(innerHeight*.85)),hareket=0,sira=0,yavas=0,fx=0,fy=0,fg=0,fh=[0,0,0];
function boy(){c.width=Math.max(2,innerWidth*olcek|0);c.height=Math.max(2,innerHeight*olcek|0);gl.viewport(0,0,c.width,c.height);uyan()}
function uyan(){hareket=performance.now();if(!sira){ot=hareket;sira=requestAnimationFrame(ciz)}}
function ciz(t){sira=0;const dt=Math.min((t-ot)/1000,.1);ot=t;
if(dt>.034&&olcek>.5){if(++yavas>25){olcek=.5;yavas=0;c.width=innerWidth*.5|0;c.height=innerHeight*.5|0;gl.viewport(0,0,c.width,c.height)}}else yavas=Math.max(0,yavas-1);
const hp=Math.min(1,scrollY/(innerHeight*.85));pp+=(hp-pp)*(sakin?1:1-Math.exp(-dt*7));
const q=pp*pp*(3-2*pp),R=innerWidth/innerHeight,dar=innerWidth<1100;
yay=Math.min(9,yay+dt*(1+yay*1.3)*(t>500?1:0));
z+=sakin?0:dt*(1.5-.9*q);
fx+=(fh[0]-fx)*(1-Math.exp(-dt*9));fy+=(fh[1]-fy)*(1-Math.exp(-dt*9));fg+=((pp<.3?fh[2]:0)-fg)*(1-Math.exp(-dt*4));
gl.uniform2f(u.R,c.width,c.height);gl.uniform1f(u.S,olcek);gl.uniform1f(u.T,z);
gl.uniform1f(u.X,q*(.5+.13/R)*R);gl.uniform1f(u.Y,.04*q);gl.uniform1f(u.G,1-q*(dar?1:.42));
gl.uniform1f(u.M,0);gl.uniform1f(u.I,0);gl.uniform1f(u.E,1.22-.27*q);gl.uniform1f(u.Q,q);
gl.uniform3f(u.F,fx,fy,fg);gl.uniform4f(u.W,0,0,yay,yay<3?1:0);
gl.uniform3fv(u.A,pal.n);gl.uniform3fv(u.B,renk);gl.uniform4fv(u.D,new Float32Array(16));
gl.drawArrays(gl.TRIANGLES,0,3);
// okurken halka durur, islemci bos kalir
if(!document.hidden&&(pp<.9?!sakin||t-hareket<1500:t-hareket<2500))sira=requestAnimationFrame(ciz)}
addEventListener('scroll',uyan,{passive:true});addEventListener('resize',boy);document.addEventListener('visibilitychange',uyan);
addEventListener('pointermove',e=>{fh=[(e.clientX-innerWidth/2)/innerHeight,(innerHeight/2-e.clientY)/innerHeight,1]},{passive:true});
c.addEventListener('webglcontextlost',yok);
boy();
})();

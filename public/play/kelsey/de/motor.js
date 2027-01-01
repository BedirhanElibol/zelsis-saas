const DIL=window.D_||'tr',DILLER={tr:'Türkçe',en:'English',de:'Deutsch',es:'Español',fr:'Français',pt:'Português'},tirnak=x=>/[“„«]/.test(x[0]);
const dilSec=()=>`<div class="dl">${Object.keys(DILLER).map(d=>`<button data-dl="${d}" class="${d==DIL?'s':''}" lang="${d}">${DILLER[d]}</button>`).join('')}</div>`,dilBag=()=>$$('[data-dl]').forEach(b=>b.onclick=()=>{try{localStorage.dil=b.dataset.dl}catch{}location.href=location.pathname+'?d='+b.dataset.dl});
/* Ortak parcalar: ses, ekran, anlatici. Hikaye hikaye.js icinde. */
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)],T=$('#t'),OTO=location.hash.startsWith('#oto'),HIZ=OTO?.1:1;
let nesil=0,saat='01:12',ac;
const bekle=ms=>{const n=nesil;return new Promise(r=>setTimeout(()=>n==nesil&&r(),ms*HIZ))};
const soz=()=>{let r;const p=new Promise(x=>r=x);p.bitir=r;return p};
/* her karede calisir, bolum degisince ya da f() true donunce durur */
const tik=(ms,f)=>{const n=nesil,t=setInterval(()=>{if(n!=nesil||f()===true)clearInterval(t)},ms);return()=>clearInterval(t)};
const HR=n=>n==nesil;
/* sesler */
const ctx=()=>{ac??=new AudioContext();if(ac.state=='suspended')ac.resume();return ac};
function ton(f,s=.12,v=.06,t=0,tip='sine',f2){try{const c=ctx(),o=c.createOscillator(),g=c.createGain(),z=c.currentTime+t;o.type=tip;o.frequency.setValueAtTime(f,z);if(f2)o.frequency.exponentialRampToValueAtTime(f2,z+s);g.gain.setValueAtTime(.0001,z);g.gain.linearRampToValueAtTime(v,z+.01);g.gain.exponentialRampToValueAtTime(.0001,z+s);o.connect(g).connect(c.destination);o.start(z);o.stop(z+s+.05)}catch{}}
function hsr(s,v,f,t=0,q=1,tip='bandpass'){try{const c=ctx(),z=c.currentTime+t,b=c.createBuffer(1,Math.max(1,c.sampleRate*s|0),c.sampleRate),d=b.getChannelData(0);for(let i=0;i<d.length;i++)d[i]=Math.random()*2-1;const o=c.createBufferSource(),l=c.createBiquadFilter(),g=c.createGain();o.buffer=b;l.type=tip;l.frequency.value=f;l.Q.value=q;g.gain.setValueAtTime(.0001,z);g.gain.linearRampToValueAtTime(v,z+s*.35);g.gain.linearRampToValueAtTime(.0001,z+s);o.connect(l).connect(g).connect(c.destination);o.start(z);return o}catch{}}
const titre=(ms=180)=>{try{navigator.vibrate?.(ms)}catch{}ton(150,ms/1000,.09,0,'square');T.classList.remove('titre');void T.offsetWidth;T.classList.add('titre')};
const vur=(t=0,v=.8)=>{ton(95,.2,v,t,'sine',48);hsr(.06,v*.7,420,t,.8)};
const adim=(t,v)=>{ton(62,.16,v,t,'sine',40);hsr(.09,v*.35,240,t,1)};
const kalp=v=>{ton(58,.13,v,0,'sine',40);ton(52,.15,v*.7,.2,'sine',36)};
const kol=()=>{for(let i=0;i<5;i++)hsr(.07,.22,1500+i*160,i*.11,5);ton(180,.08,.06,.1,'square');ton(150,.08,.06,.42,'square')};
const korku=()=>{ton(70,1.6,.35,0,'sawtooth',45);ton(1480,1.3,.07,0,'sawtooth',1390);ton(1567,1.3,.06,0,'sawtooth',1500)};
let ugl,czr;
const ugultu=v=>{try{const c=ctx();if(!ugl){const a=c.createOscillator(),b=c.createOscillator();ugl=c.createGain();a.frequency.value=49;b.frequency.value=51.3;ugl.gain.value=0;a.connect(ugl);b.connect(ugl);ugl.connect(c.destination);a.start();b.start()}ugl.gain.cancelScheduledValues(c.currentTime);ugl.gain.setTargetAtTime(v,c.currentTime,.5)}catch{}};
const cizirti=v=>{try{const c=ctx();if(!czr){const b=c.createBuffer(1,c.sampleRate*2,c.sampleRate),d=b.getChannelData(0);for(let i=0;i<d.length;i++)d[i]=Math.random()*2-1;const o=c.createBufferSource(),l=c.createBiquadFilter();o.buffer=b;o.loop=true;l.type='bandpass';l.frequency.value=1700;l.Q.value=.5;czr=c.createGain();czr.gain.value=0;o.connect(l).connect(czr).connect(c.destination);o.start()}czr.gain.cancelScheduledValues(c.currentTime);czr.gain.setTargetAtTime(v,c.currentTime,.08)}catch{}};
/* anlatici konusurken cok hafif piyano */
const NOTA=[220,261.6,329.6,293.7,246.9,196,174.6,220];let nk=0;
const piyano=()=>{const f=NOTA[nk++%NOTA.length];ton(f,2.8,.045);ton(f*2,1.7,.014);if(nk%4==1)ton(f/2,3.4,.05)};
/* ekran */
const ek=(cls,h,stil='')=>{$('#e').innerHTML=`<div class="ek ${cls}" style="${stil}">${h}</div>`;return $('.ek')};
const st=(sag='')=>`<div class="st"><span class="sa">${saat}</span><span>${sag||(DIL=='tr'?'%'+pil:pil+'%')}</span></div>`;
let pil=4;
const zam=s=>{saat=s;$$('.sa').forEach(e=>e.textContent=s)};
let serT;const serit=(m,ms=4200)=>{const s=$('#ser');s.textContent=m;s.classList.add('v');clearTimeout(serT);serT=setTimeout(()=>s.classList.remove('v'),ms*HIZ)};
const uzy=m=>'{a} entfernt'.replace('{a}',m),uzk=m=>`<em class="uzk">${uzy(m)}</em>`,uz=m=>{const e=$('.uzk');if(e)e.textContent=uzy(m)};
const tikla=(sec,yazi)=>{const e=typeof sec=='string'?$(sec):sec,p=soz();if(yazi)e.innerHTML=`<button class="dg oto">${yazi}</button>`;(yazi?e.firstChild:e).onclick=()=>{ton(500,.08,.04);p.bitir()};return p};
/* anlatici: yazi yavas yavas gelir. Dokununca once cumle tamamlanir, sonra yenisi baslar. */
async function anlat(resim,bolum,cumle,son='Weiter',konum='center'){cumle=cumle.filter(Boolean);
 ugultu(0);cizirti(0);$('#ser').classList.remove('v');
 const e=ek('anl',`${bolum?`<div class="bol">${bolum}</div>`:''}<div class="yy"></div><div class="dvm">&nbsp;</div>`,`background-image:url(img/${resim}.jpg);background-position:${konum}`),yy=$('.yy'),dv=$('.dvm');
 let dok=0;e.onclick=()=>dok++;const dur=tik(4200,()=>{if(!e.isConnected)return true;piyano()});piyano();
 ugultu(.05);const nef=tik(7000,()=>{if(!e.isConnected)return true;hsr(3.2,.02,520,0,3)});
 for(let i=0;i<cumle.length;i++){const eski=yy.firstChild;if(eski){eski.classList.add('git');await bekle(450)}yy.innerHTML='';
  const p=document.createElement('p');yy.append(p);dok=0;dv.className='dvm';dv.innerHTML='&nbsp;';let bitti=0;const a=akit(p,cumle[i],anlRol);a.then(()=>bitti=1);
  while(!bitti&&!dok)await bekle(60);a.hepsi();
  if(i==cumle.length-1)break;
  await bekle(250);dok=0;dv.className='dvm bek oto2';dv.textContent='Tippen, um weiterzulesen';while(!dok)await bekle(60);sus()}
 await bekle(300);dv.className='';e.onclick=null;await tikla(dv,son);sus();nef();ugultu(0);dur()}

/* oyuncunun kararlari */
const S0=()=>({kurtar:[],polis:0,sup:'',H:[],kagit:0,ses:1});let S=S0();
const sSakla=()=>{try{localStorage['lily-s']=JSON.stringify(S)}catch{}};
try{S={...S,...JSON.parse(localStorage['lily-s']||'{}')}}catch{}
/* sesler: anlatici kim oldugunu saklar (kalin erkek sesi), sonda gercek sesine doner */
const ROL={anlatici:['ahmet',.55,.8,1],sophie:['emel',1.35,.92,1],lily:['emel',1.05,1,.95],cocuk:['emel',1.75,1,1],margaret:['emel',.6,.76,.75],polis:['ahmet',1,1.02,.85]};
let anlRol='anlatici',sesHata=0,sozTut;
/* her dilin erkek ve kadin sesi. Sirayla aranir */
const SESAD={tr:{},en:{ahmet:['christopher','guy','eric','uk english male','david','mark'],emel:['aria','jenny','michelle','zira','female']},de:{ahmet:['conrad','killian','florian','stefan'],emel:['katja','amala','hedda']},es:{ahmet:['alvaro','jorge','pablo'],emel:['elvira','dalia','helena','laura']},fr:{ahmet:['henri','remy','paul','claude'],emel:['denise','eloise','julie','hortense']},pt:{ahmet:['antonio','daniel'],emel:['francisca','thalita','maria']}};
const LANG={tr:'tr-TR',en:'en-US',de:'de-DE',es:'es-ES',fr:'fr-FR',pt:'pt-BR'}[DIL];
const sesBul=(ad='emel')=>{try{const A=speechSynthesis.getVoices().filter(v=>v.lang.toLowerCase().startsWith(DIL)&&!/tolga/i.test(v.name)),B=A.filter(v=>v.lang.replace('_','-')==LANG),L=B.length?B:A;for(const n of[ad,...(SESAD[DIL][ad]||[])]){const v=L.find(v=>v.name.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g,'').includes(n));if(v)return v}return L[0]}catch{}};
let sesNo=0;const sus=()=>{sesNo++;try{speechSynthesis.cancel()}catch{}};
/* tek cumle okur. kelime(i): su an okunan harfin yeri. false donerse ses cikmadi */
function de1(x,rol,kelime){const[ad,p,h,g]=ROL[rol],v=!OTO&&S.ses&&sesHata<2&&sesBul(ad);if(!v)return Promise.resolve(false);const no=sesNo;
 return new Promise(ok=>{let bas=0,sinir=0,bitti=0;const son=q=>{if(bitti)return;bitti=1;clearInterval(z);ok(q)};
  const u=sozTut=new SpeechSynthesisUtterance(x.replace(/[“”„«»]/g,' '));u.voice=v;u.lang=LANG;u.pitch=p;u.rate=h;u.volume=g;
  const t0=Date.now(),z=setInterval(()=>{if(no!=sesNo)return son(true);if(!bas){if(Date.now()-t0>4000){sesHata++;try{speechSynthesis.cancel()}catch{}son(false)}return}const ms=Date.now()-bas;if(!sinir&&ms>500)kelime?.(ms/(78/h));if(ms>x.length*170+4000)son(true)},70);
  u.onstart=()=>{bas=Date.now();sesHata=0};u.onboundary=e=>{if(e.name&&e.name!='word')return;sinir=1;kelime?.(e.charIndex)};u.onend=()=>son(true);u.onerror=()=>{if(no==sesNo&&!bas)sesHata++;son(bas>0||no!=sesNo)};
  try{speechSynthesis.speak(u)}catch{son(false)}})}
const parcala=x=>{const L=[];let y=0;for(const c of x.split(/(?<=[.?!…](?:\s?[”“»])?)[ \n]+/)){const b=x.indexOf(c,y);L.push([b,c]);y=b+c.length}return L};
/* altyazi: butun cumle bastan yerlesir, kelimeler yalniz gorunur olur. Satirlar hic oynamaz */
function akit(el,x,rol,ara=430){sus();const no=sesNo;el.textContent='';const W=[];let y=0;for(const c of x.split(/( +)/)){if(c.trim()){const b=document.createElement('b');b.className='kl';b.textContent=c;el.append(b);W.push([y,b])}else el.append(c);y+=c.length}
 const ac=n=>{for(const[b,e]of W)if(b<=n)e.classList.add('v')},rf=typeof rol=='function'?rol:()=>rol;
 const p=(async()=>{for(const[b,c]of parcala(x)){if(no!=sesNo||!el.isConnected)break;const ok=await de1(c,rf(c),i=>ac(b+Math.min(i,c.length-1)));
   if(!ok)for(const[k]of W)if(k>=b&&k<b+c.length){if(no!=sesNo)break;ac(k);await bekle(210)}
   ac(b+c.length-1);if(no==sesNo)await bekle(ara)}ac(1e9)})();p.hepsi=()=>ac(1e9);return p}
const COCUK=['In den Geheimschrank?','Und wem soll ich es nicht geben?','Quak quak, ich bin doch hier.','Kelsey, sag du es auch!','Lösch das Foto, da hab ich die Augen zu.','Wo ist es hin?','So wie da, wo der Frosch sich versteckt?','Du kommst wieder, versprochen?'];
const kim=c=>COCUK.includes(c.replace(/[“”„«»]/g,'').trim())?'cocuk':'lily';
/* harfleri yerinden oynatmadan netlestirir */
function netle(el,x,o){if(el.dataset.x!=x||!el.querySelector('.hr')){el.dataset.x=x;el.innerHTML=x.split(' ').map(w=>`<span class="kw">${[...w].map(c=>`<span class="hr">${c}</span>`).join('')}</span>`).join(' ');el.es=[...el.querySelectorAll('.hr')].map(e=>[e,Math.random()])}for(const[e,t]of el.es)e.classList.toggle('v',t<o)}

/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['“police station first. i’ll explain later”','Kelsey to Cody, November 18'],
 garajnot:['“if i say i didn’t see it, i won’t sleep”','Kelsey’s note, November 12'],
 hastane:['She called the hospital without giving her name','Kelsey’s note, November 15'],
 duymasin:['“Let’s talk alone tomorrow. Margaret mustn’t hear.”','Daniel, November 8'],
 unutmam:['“if you go i’ll never forget it”','Evan, November 18'],
 cikma:['“Don’t go anywhere tonight, you’ll catch cold.”','Margaret, November 18'],
 boya:['Broken headlight, red paint on it','Garage photo, November 12'],
 golge:['Someone standing in the back door','Garage photo, November 12'],
 mektup:['Four love letters','Evan, November 3'],
 binmesin:['“Sophie doesn’t get in the car when I’m away.”','Daniel, November 10'],
 garajbos:['The garage was empty, Kelsey and Sophie were home','November 11, 20:15'],
 bisiklet:['Car hit young man on red bicycle and drove off, 21:40','Newspaper, November 12'],
 para:['“Forget what you think you saw.”','Someone, name deleted, November 17'],
 evde:['Margaret’s phone is at home','Family map, November 11, 21:40'],
 bar:['The car was outside the bar from 20:18 to 21:32','Family map, November 11'],
 uyudun:['“Are you asleep?”','Daniel, November 8, 22:55'],
 iskelede:['“I’ll be at the dock at ten thirty.”','Daniel, November 18'],
 haberi:['“i asked, mom didn’t know about it”','Evan, November 18'],
 nekarakol:['“what police station”','Cody, November 18'],
 posta:['They were going to meet at the mailbox at 23:00','Kelsey to Cody, November 18'],
 sure:['“you have until friday to tell them. or i will”','Kelsey, November 17'],
 aramizda:['“What we said yesterday stays between us.”','Daniel, November 10'],
 iade:['She put the 400 dollars back','Photo of the jar, November 17'],
 okul:['She was going back to school in January','Kelsey’s note, October 29'],
 takim:['Evan left Dunmore at 21:38','Family map, November 11'],
 dunmore:['Daniel’s phone is in Dunmore','Family map, November 11, 21:40'],
 garajda:['The car pulled into the garage at 21:47','Family map, November 11'],
 fincan:['There was wine in the coffee mug','A photo I saved, November 5'],
 bot:['Evan’s boots were bone dry','A photo I saved, November 12'],
 anahtar:['Only Margaret had the key to the boathouse','A photo I saved, November 8'],
 uykusuz:['Daniel couldn’t sleep at night','A photo I saved, November 10'],
 boyaci:['A car paint shop called the house','Calls, November 16'],
 arama:['She spoke to the hospital for 4 minutes','Calls, November 15'],
 satmis:['They sold the silver car two days later','Message from her mother, 2019'],
 basagri:['Margaret: “I had a headache, I went to bed early.”','Message from her mother, November 20, 2016'],
 kayikta:['Margaret was in the boathouse from 23:12 to 23:28','Family map, November 18'],
 pencere:['“saved you the window side”','Jess, January 9, 2017'],
 unutmus:['“margaret forgot her phone in the kitchen”','Kelsey to Jess, November 11, 21:05']};
const BAG={
 'okul+pencere':'Jess kept the room anyway. She paid for it on her own, so the window side would stay empty.',
 'garajnot+karakol':'Kelsey wasn’t running away. She was going to tell the police what she saw in the garage.',
 'bisiklet+boya':'The bicycle was red, and so is the paint on the bumper. The car that hit that boy was in this family’s garage.',
 'golge+para':'The person in the door knew what Kelsey had seen. They must have left the money too, to keep her quiet.',
 'evde+unutmus':'Wait. It wasn’t Margaret who was home, it was her phone. Then who was driving the car?',
 'bisiklet+hastane':'Kelsey was worried about the boy in the hospital. She called every day to ask.',
 'bar+binmesin':'Daniel knew his wife was drinking and driving. That was the secret he kept.',
 'basagri+kayikta':'She said she went to bed early. At that hour she was in the boathouse. For ten years she looked Kelsey’s mother in the eye and lied.',
 'boya+boyaci':'After the accident they took the car to a paint shop. They tried to cover the marks.',
 'boya+satmis':'As soon as Kelsey was gone they sold the car too. So nobody would look closely.',
 'bot+takim':'Evan was on the bus that evening, and went straight to bed. His boots weren’t even wet. It wasn’t him.',
 'bisiklet+garajbos':'The car wasn’t in the garage when the accident happened.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['I think I’m close. But something’s missing.','There’s something between these two. I need clearer proof.','I may be in the right place. But nobody would believe me with this.','Something tells me to keep going. These two aren’t enough on their own.','I have an idea, but I’m not sure yet.'],
 yok:['No, these have nothing to do with each other.','This leads nowhere.','I’m forcing it. Let me look at something else.','They don’t fit together in my head.','Could be, but nothing here shows it.'],
 bos:['I don’t see anything in this.','This doesn’t tell me anything.','Doesn’t seem important.'],
 al:['I’ll keep this in mind.','This could be useful.','This goes on the board.','I’ll hold on to this.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('I already have this one.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Board</h2><button class="ipb">Think</button></div><div class="ic">${S.kagit?'<button class="kgb">The paper from under the door</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">The board is empty. When I tap a line in the phone that matters to me, it lands here.</p>'}${bagli.size?`<small style="margin-top:20px">What I’ve worked out</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'I don’t have much. I should look through the phone some more.':k.length>1?'There are two things I don’t understand. The answers must be somewhere in here.':'There’s one more thing I don’t understand.'):'For now, the pieces fit.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Back to the board</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Back to the board':'Back to the phone').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('What does this go with? <button class="atb">Take off the board</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('I already worked this out.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('Nothing else comes to mind.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('The answer is right in front of me, I can feel it. Should I think a bit longer?')}yanlis=0;sec=a;ciz('I keep coming back to this. What would explain it?')};
 ciz()}
const YER={basagri:'What did Margaret say about that night? Kelsey’s mother must have written something after the police.',kayikta:'Where did everyone stop that night? The map has it all.',karakol:'Where was Kelsey going that night? She must have told someone.',garajnot:'Kelsey may have written down what she saw.',boya:'I’m missing something in that garage photo.',golge:'I’m missing something in that garage photo.',bisiklet:'Something happened in town on that date. I think I saw a news story.',para:'Why was that money in the jar?',evde:'Where was everyone when the accident happened? I should look at the map again.',unutmus:'Kelsey was home that evening. She may have told her best friend what she saw.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

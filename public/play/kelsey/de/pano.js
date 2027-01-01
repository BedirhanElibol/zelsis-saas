/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['„erst zur polizei. erklär ich dir später“','Kelsey an Cody, 18. November'],
 garajnot:['„wenn ich sage, ich hab nichts gesehen, kann ich nicht schlafen“','Kelseys Notiz, 12. November'],
 hastane:['Sie rief im Krankenhaus an, ohne ihren Namen zu nennen','Kelseys Notiz, 15. November'],
 duymasin:['„Reden wir morgen allein. Margaret darf nichts hören.“','Daniel, 8. November'],
 unutmam:['„wenn du gehst, vergess ich das nie“','Evan, 18. November'],
 cikma:['„Geh heute Nacht nicht raus, du erkältest dich.“','Margaret, 18. November'],
 boya:['Kaputter Scheinwerfer, rote Farbe daran','Foto aus der Garage, 12. November'],
 golge:['Jemand steht in der hinteren Tür','Foto aus der Garage, 12. November'],
 mektup:['Vier Liebesbriefe','Evan, 3. November'],
 binmesin:['„Sophie steigt nicht ins Auto, wenn ich nicht da bin.“','Daniel, 10. November'],
 garajbos:['Die Garage war leer, Kelsey und Sophie waren zu Hause','11. November, 20:15'],
 bisiklet:['Auto erfasst jungen Mann auf rotem Fahrrad und fährt weiter, 21:40','Zeitung, 12. November'],
 para:['„Vergiss, was du gesehen zu haben glaubst.“','Jemand, Name gelöscht, 17. November'],
 evde:['Margarets Handy ist zu Hause','Familienkarte, 11. November, 21:40'],
 bar:['Das Auto stand von 20:18 bis 21:32 vor der Bar','Familienkarte, 11. November'],
 uyudun:['„Schläfst du schon?“','Daniel, 8. November, 22:55'],
 iskelede:['„Ich bin um halb elf am Steg.“','Daniel, 18. November'],
 haberi:['„hab gefragt, mama wusste nichts davon“','Evan, 18. November'],
 nekarakol:['„wieso polizei“','Cody, 18. November'],
 posta:['Sie wollten sich um 23:00 am Briefkasten treffen','Kelsey an Cody, 18. November'],
 sure:['„bis freitag erzählen sie es. sonst tu ich es“','Kelsey, 17. November'],
 aramizda:['„Was wir gestern besprochen haben, bleibt unter uns.“','Daniel, 10. November'],
 iade:['Sie hat die 400 Dollar zurückgelegt','Foto vom Glas, 17. November'],
 okul:['Im Januar wollte sie zurück ans College','Kelseys Notiz, 29. Oktober'],
 takim:['Evan fuhr um 21:38 in Dunmore los','Familienkarte, 11. November'],
 dunmore:['Daniels Handy ist in Dunmore','Familienkarte, 11. November, 21:40'],
 garajda:['Das Auto fuhr um 21:47 in die Garage','Familienkarte, 11. November'],
 fincan:['In der Kaffeetasse war Wein','Ein Foto, das ich gerettet habe, 5. November'],
 bot:['Evans Stiefel waren staubtrocken','Ein Foto, das ich gerettet habe, 12. November'],
 anahtar:['Den Schlüssel zum Bootshaus hatte nur Margaret','Ein Foto, das ich gerettet habe, 8. November'],
 uykusuz:['Daniel konnte nachts nicht schlafen','Ein Foto, das ich gerettet habe, 10. November'],
 boyaci:['Eine Autolackiererei hat im Haus angerufen','Anrufe, 16. November'],
 arama:['Sie sprach 4 Minuten mit dem Krankenhaus','Anrufe, 15. November'],
 satmis:['Zwei Tage später haben sie das silberne Auto verkauft','Nachricht ihrer Mutter, 2019'],
 basagri:['Margaret: „Ich hatte Kopfschmerzen und bin früh ins Bett.“','Nachricht ihrer Mutter, 20. November 2016'],
 kayikta:['Margaret war von 23:12 bis 23:28 im Bootshaus','Familienkarte, 18. November'],
 pencere:['„den fensterplatz hab ich dir freigehalten“','Jess, 9. Januar 2017'],
 unutmus:['„margaret hat ihr handy in der küche vergessen“','Kelsey an Jess, 11. November, 21:05']};
const BAG={
 'okul+pencere':'Jess hat das Zimmer trotzdem behalten. Sie hat es allein bezahlt, damit der Fensterplatz frei blieb.',
 'garajnot+karakol':'Kelsey wollte nicht weglaufen. Sie wollte der Polizei erzählen, was sie in der Garage gesehen hatte.',
 'bisiklet+boya':'Das Fahrrad war rot, die Farbe an der Stoßstange auch. Das Auto, das den Jungen erfasst hat, stand in dieser Garage.',
 'golge+para':'Die Person in der Tür wusste, was Kelsey gesehen hatte. Das Geld muss auch von ihr sein, damit Kelsey schweigt.',
 'evde+unutmus':'Moment. Nicht Margaret war zu Hause, nur ihr Handy. Wer saß dann am Steuer?',
 'bisiklet+hastane':'Kelsey machte sich Sorgen um den Jungen im Krankenhaus. Jeden Tag rief sie an und fragte nach ihm.',
 'bar+binmesin':'Daniel wusste, dass seine Frau trinkt und dann fährt. Das war sein Geheimnis.',
 'basagri+kayikta':'Früh ins Bett, sagte sie. Um die Zeit war sie im Bootshaus. Zehn Jahre lang hat sie Kelseys Mutter ins Gesicht gelogen.',
 'boya+boyaci':'Nach dem Unfall brachten sie das Auto zum Lackierer. Sie wollten die Spuren verdecken.',
 'boya+satmis':'Kaum war Kelsey weg, haben sie auch das Auto verkauft. Damit niemand genau hinsieht.',
 'bot+takim':'Evan saß an dem Abend im Bus und ging danach gleich ins Bett. Seine Stiefel waren nicht mal nass. Er war es nicht.',
 'bisiklet+garajbos':'Als der Unfall passierte, war das Auto nicht in der Garage.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['Ich glaube, ich bin nah dran. Aber etwas fehlt.','Zwischen den beiden ist etwas. Ich brauche einen klareren Beweis.','Vielleicht bin ich richtig. Aber damit glaubt mir niemand.','Etwas sagt mir, mach weiter. Die beiden allein reichen nicht.','Mir kommt eine Idee, aber ich bin noch nicht sicher.'],
 yok:['Nein, das hat nichts miteinander zu tun.','Das führt nirgendwohin.','Ich erzwinge es. Ich sehe mir etwas anderes an.','Das passt in meinem Kopf nicht zusammen.','Kann sein, aber nichts spricht dafür.'],
 bos:['Darin sehe ich nichts.','Das sagt mir nichts.','Scheint nicht wichtig zu sein.'],
 al:['Das merke ich mir.','Das könnte mir helfen.','Das kommt an die Pinnwand.','Das hebe ich mir auf.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('Das habe ich schon.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Pinnwand</h2><button class="ipb">Nachdenken</button></div><div class="ic">${S.kagit?'<button class="kgb">Der Zettel unter der Tür</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">Die Pinnwand ist leer. Tippe ich im Handy auf eine Zeile, die mir wichtig scheint, landet sie hier.</p>'}${bagli.size?`<small style="margin-top:20px">Was ich herausgefunden habe</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'Ich habe noch nicht viel. Ich sollte weiter im Handy suchen.':k.length>1?'Zwei Dinge verstehe ich nicht. Die Antworten müssen hier irgendwo stecken.':'Eine Sache verstehe ich noch nicht.'):'Im Moment passt alles zusammen.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Zurück zur Pinnwand</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Zurück zur Pinnwand':'Zurück zum Handy').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('Womit gehört das zusammen? <button class="atb">Von der Pinnwand nehmen</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('Das habe ich schon herausgefunden.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('Mehr fällt mir nicht ein.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('Die Antwort liegt direkt vor mir, das spüre ich. Soll ich noch etwas nachdenken?')}yanlis=0;sec=a;ciz('Daran bleibe ich immer wieder hängen. Was würde es erklären?')};
 ciz()}
const YER={basagri:'Was hat Margaret über die Nacht gesagt? Kelseys Mutter muss nach der Polizei etwas geschrieben haben.',kayikta:'Wer war in der Nacht wo? Auf der Karte steht alles.',karakol:'Wohin wollte Kelsey in der Nacht? Jemandem muss sie es gesagt haben.',garajnot:'Vielleicht hat Kelsey aufgeschrieben, was sie gesehen hat.',boya:'Auf dem Foto aus der Garage übersehe ich etwas.',golge:'Auf dem Foto aus der Garage übersehe ich etwas.',bisiklet:'An dem Tag ist in der Stadt etwas passiert. Ich glaube, da war ein Zeitungsartikel.',para:'Warum lag das Geld in dem Glas?',evde:'Wo waren alle, als der Unfall passierte? Ich sollte noch mal auf die Karte sehen.',unutmus:'Kelsey war an dem Abend zu Hause. Vielleicht hat sie es ihrer besten Freundin erzählt.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

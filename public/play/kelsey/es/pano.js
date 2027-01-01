/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['“primero a la policía. luego te explico”','De Kelsey a Cody, 18 de noviembre'],
 garajnot:['“si digo que no lo vi, no podré dormir”','Nota de Kelsey, 12 de noviembre'],
 hastane:['Llamó al hospital sin decir su nombre','Nota de Kelsey, 15 de noviembre'],
 duymasin:['“Hablemos mañana a solas. Que no se entere Margaret.”','Daniel, 8 de noviembre'],
 unutmam:['“si te vas, no lo olvidaré nunca”','Evan, 18 de noviembre'],
 cikma:['“No salgas esta noche, te vas a resfriar.”','Margaret, 18 de noviembre'],
 boya:['Faro roto, con pintura roja','Foto del garaje, 12 de noviembre'],
 golge:['Alguien de pie en la puerta del fondo','Foto del garaje, 12 de noviembre'],
 mektup:['Cuatro cartas de amor','Evan, 3 de noviembre'],
 binmesin:['“Que Sophie no suba al coche si no estoy yo.”','Daniel, 10 de noviembre'],
 garajbos:['El garaje estaba vacío, Kelsey y Sophie estaban en casa','11 de noviembre, 20:15'],
 bisiklet:['Un coche atropella a un joven en una bicicleta roja y huye, 21:40','Periódico, 12 de noviembre'],
 para:['“Olvida lo que crees que viste.”','Alguien, nombre borrado, 17 de noviembre'],
 evde:['El teléfono de Margaret está en casa','Mapa familiar, 11 de noviembre, 21:40'],
 bar:['El coche estuvo frente al bar de 20:18 a 21:32','Mapa familiar, 11 de noviembre'],
 uyudun:['“¿Estás dormida?”','Daniel, 8 de noviembre, 22:55'],
 iskelede:['“A las diez y media estaré en el muelle.”','Daniel, 18 de noviembre'],
 haberi:['“le pregunté, mamá no sabía nada”','Evan, 18 de noviembre'],
 nekarakol:['“cómo que a la policía”','Cody, 18 de noviembre'],
 posta:['Iban a verse en el buzón a las 23:00','De Kelsey a Cody, 18 de noviembre'],
 sure:['“tienen hasta el viernes para contarlo. si no, lo cuento yo”','Kelsey, 17 de noviembre'],
 aramizda:['“Lo que hablamos ayer queda entre nosotros.”','Daniel, 10 de noviembre'],
 iade:['Devolvió los 400 dólares','Foto del frasco, 17 de noviembre'],
 okul:['En enero iba a volver a la universidad','Nota de Kelsey, 29 de octubre'],
 takim:['Evan salió de Dunmore a las 21:38','Mapa familiar, 11 de noviembre'],
 dunmore:['El teléfono de Daniel está en Dunmore','Mapa familiar, 11 de noviembre, 21:40'],
 garajda:['El coche entró en el garaje a las 21:47','Mapa familiar, 11 de noviembre'],
 fincan:['En la taza de café había vino','Una foto que salvé, 5 de noviembre'],
 bot:['Las botas de Evan estaban sequísimas','Una foto que salvé, 12 de noviembre'],
 anahtar:['Solo Margaret tenía la llave del cobertizo del lago','Una foto que salvé, 8 de noviembre'],
 uykusuz:['Daniel no podía dormir por las noches','Una foto que salvé, 10 de noviembre'],
 boyaci:['Un taller de pintura llamó a la casa','Llamadas, 16 de noviembre'],
 arama:['Habló 4 minutos con el hospital','Llamadas, 15 de noviembre'],
 satmis:['Vendieron el coche plateado dos días después','Mensaje de su madre, 2019'],
 basagri:['Margaret: “Me dolía la cabeza, me acosté temprano.”','Mensaje de su madre, 20 de noviembre de 2016'],
 kayikta:['Margaret estuvo en el cobertizo de 23:12 a 23:28','Mapa familiar, 18 de noviembre'],
 pencere:['“te guardé el lado de la ventana”','Jess, 9 de enero de 2017'],
 unutmus:['“margaret se olvidó el teléfono en la cocina”','De Kelsey a Jess, 11 de noviembre, 21:05']};
const BAG={
 'okul+pencere':'Jess se quedó con la habitación igual. La pagó sola para que el lado de la ventana siguiera libre.',
 'garajnot+karakol':'Kelsey no huía de la casa. Iba a contarle a la policía lo que vio en el garaje.',
 'bisiklet+boya':'La bicicleta era roja, y la pintura del parachoques también. El coche que atropelló a ese chico estaba en el garaje de esta casa.',
 'golge+para':'La persona de la puerta sabía lo que Kelsey había visto. Seguro que también dejó el dinero, para que callara.',
 'evde+unutmus':'Un momento. La que estaba en casa no era Margaret, era su teléfono. Entonces, ¿quién conducía el coche?',
 'bisiklet+hastane':'A Kelsey le preocupaba el chico del hospital. Llamaba cada día para preguntar por él.',
 'bar+binmesin':'Daniel sabía que su mujer bebía y luego conducía. Ese era el secreto que guardaba.',
 'basagri+kayikta':'Dijo que se acostó temprano. A esa hora estaba en el cobertizo. Diez años mintiéndole a la cara a la madre de Kelsey.',
 'boya+boyaci':'Después del accidente llevaron el coche a pintar. Querían tapar las marcas.',
 'boya+satmis':'En cuanto desapareció Kelsey vendieron también el coche. Para que nadie lo mirara de cerca.',
 'bot+takim':'Evan iba en el autobús esa noche y al llegar se acostó. Ni siquiera se mojó las botas. No fue él.',
 'bisiklet+garajbos':'Cuando ocurrió el accidente, el coche no estaba en el garaje.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['Creo que estoy cerca. Pero falta algo.','Hay algo entre estas dos. Necesito una prueba más clara.','Puede que vaya bien. Pero con esto no me creería nadie.','Algo me dice que siga. Estas dos solas no bastan.','Se me ocurre algo, pero aún no lo veo claro.'],
 yok:['No, esto no tiene nada que ver.','De aquí no sale nada.','Lo estoy forzando. Voy a mirar otra cosa.','No me encajan en la cabeza.','Puede ser, pero nada lo demuestra.'],
 bos:['No veo nada en esto.','Esto no me dice nada.','No parece importante.'],
 al:['Lo tendré en cuenta.','Esto me puede servir.','Esto va al tablero.','Me lo guardo.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('Esto ya lo tengo.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Tablero</h2><button class="ipb">Pensar</button></div><div class="ic">${S.kagit?'<button class="kgb">El papel que pasaron bajo la puerta</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">El tablero está vacío. Si toco en el teléfono una línea que me parece importante, aparece aquí.</p>'}${bagli.size?`<small style="margin-top:20px">Lo que he descubierto</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'No tengo gran cosa. Debería mirar más en el teléfono.':k.length>1?'Hay dos cosas que no entiendo. Las respuestas tienen que estar por aquí.':'Hay una cosa más que no entiendo.'):'Por ahora todo encaja.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Volver al tablero</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Volver al tablero':'Volver al teléfono').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('¿Con qué encaja esto? <button class="atb">Quitar del tablero</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('Esto ya lo he resuelto.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('No se me ocurre nada más.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('Tengo la respuesta delante, lo siento. ¿Lo pienso un poco más?')}yanlis=0;sec=a;ciz('Siempre vuelvo a esto. ¿Qué lo explicaría?')};
 ciz()}
const YER={basagri:'¿Qué dijo Margaret de aquella noche? La madre de Kelsey debió de escribir algo después de ir a la policía.',kayikta:'¿Dónde estuvo cada uno aquella noche? El mapa lo guarda todo.',karakol:'¿Adónde iba Kelsey aquella noche? A alguien se lo habrá dicho.',garajnot:'Puede que Kelsey escribiera lo que vio.',boya:'Se me escapa algo en esa foto del garaje.',golge:'Se me escapa algo en esa foto del garaje.',bisiklet:'Ese día pasó algo en el pueblo. Creo que vi una noticia.',para:'¿Por qué estaba ese dinero en el frasco?',evde:'¿Dónde estaba cada uno a la hora del accidente? Debería mirar otra vez el mapa.',unutmus:'Kelsey estaba en casa esa noche. Puede que se lo contara a su mejor amiga.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

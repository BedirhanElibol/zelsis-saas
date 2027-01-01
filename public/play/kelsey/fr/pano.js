/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['« d’abord la police. je t’explique après »','De Kelsey à Cody, 18 novembre'],
 garajnot:['« si je dis que j’ai rien vu, je dormirai plus »','Note de Kelsey, 12 novembre'],
 hastane:['Elle a appelé l’hôpital sans donner son nom','Note de Kelsey, 15 novembre'],
 duymasin:['« Parlons demain, seuls. Margaret ne doit pas entendre. »','Daniel, 8 novembre'],
 unutmam:['« si tu pars, je l’oublierai jamais »','Evan, 18 novembre'],
 cikma:['« Ne sors pas ce soir, tu vas prendre froid. »','Margaret, 18 novembre'],
 boya:['Phare cassé, avec de la peinture rouge','Photo du garage, 12 novembre'],
 golge:['Quelqu’un debout dans la porte du fond','Photo du garage, 12 novembre'],
 mektup:['Quatre lettres d’amour','Evan, 3 novembre'],
 binmesin:['« Sophie ne monte pas en voiture quand je ne suis pas là. »','Daniel, 10 novembre'],
 garajbos:['Le garage était vide, Kelsey et Sophie étaient à la maison','11 novembre, 20:15'],
 bisiklet:['Une voiture renverse un jeune à vélo rouge et s’enfuit, 21:40','Journal, 12 novembre'],
 para:['« Oublie ce que tu crois avoir vu. »','Quelqu’un, nom effacé, 17 novembre'],
 evde:['Le téléphone de Margaret est à la maison','Carte de la famille, 11 novembre, 21:40'],
 bar:['La voiture était devant le bar de 20:18 à 21:32','Carte de la famille, 11 novembre'],
 uyudun:['« Tu dors ? »','Daniel, 8 novembre, 22:55'],
 iskelede:['« Je serai au ponton à dix heures et demie. »','Daniel, 18 novembre'],
 haberi:['« j’ai demandé, maman était pas au courant »','Evan, 18 novembre'],
 nekarakol:['« comment ça la police »','Cody, 18 novembre'],
 posta:['Ils devaient se retrouver à la boîte aux lettres à 23:00','De Kelsey à Cody, 18 novembre'],
 sure:['« vous avez jusqu’à vendredi pour le dire. sinon je le dirai »','Kelsey, 17 novembre'],
 aramizda:['« Ce qu’on s’est dit hier reste entre nous. »','Daniel, 10 novembre'],
 iade:['Elle a remis les 400 dollars','Photo du bocal, 17 novembre'],
 okul:['En janvier, elle devait reprendre la fac','Note de Kelsey, 29 octobre'],
 takim:['Evan a quitté Dunmore à 21:38','Carte de la famille, 11 novembre'],
 dunmore:['Le téléphone de Daniel est à Dunmore','Carte de la famille, 11 novembre, 21:40'],
 garajda:['La voiture est entrée au garage à 21:47','Carte de la famille, 11 novembre'],
 fincan:['Il y avait du vin dans la tasse à café','Une photo que j’ai sauvée, 5 novembre'],
 bot:['Les bottes d’Evan étaient toutes sèches','Une photo que j’ai sauvée, 12 novembre'],
 anahtar:['Seule Margaret avait la clé du hangar à bateaux','Une photo que j’ai sauvée, 8 novembre'],
 uykusuz:['Daniel ne dormait pas la nuit','Une photo que j’ai sauvée, 10 novembre'],
 boyaci:['Un garage de peinture auto a appelé la maison','Appels, 16 novembre'],
 arama:['Elle a parlé 4 minutes avec l’hôpital','Appels, 15 novembre'],
 satmis:['Ils ont vendu la voiture grise deux jours après','Message de sa mère, 2019'],
 basagri:['Margaret : « J’avais mal à la tête, je me suis couchée tôt. »','Message de sa mère, 20 novembre 2016'],
 kayikta:['Margaret était au hangar de 23:12 à 23:28','Carte de la famille, 18 novembre'],
 pencere:['« je t’ai gardé le côté fenêtre »','Jess, 9 janvier 2017'],
 unutmus:['« margaret a oublié son téléphone dans la cuisine »','De Kelsey à Jess, 11 novembre, 21:05']};
const BAG={
 'okul+pencere':'Jess a quand même gardé la chambre. Elle l’a payée seule, pour que le côté fenêtre reste libre.',
 'garajnot+karakol':'Kelsey ne s’enfuyait pas. Elle allait raconter à la police ce qu’elle avait vu dans le garage.',
 'bisiklet+boya':'Le vélo était rouge, la peinture sur le pare-chocs aussi. La voiture qui a renversé ce garçon était dans le garage de cette maison.',
 'golge+para':'La personne dans la porte savait ce que Kelsey avait vu. L’argent doit venir d’elle aussi, pour que Kelsey se taise.',
 'evde+unutmus':'Attends. Ce n’est pas Margaret qui était à la maison, c’est son téléphone. Alors qui était au volant ?',
 'bisiklet+hastane':'Kelsey s’inquiétait pour le garçon de l’hôpital. Elle appelait chaque jour pour prendre des nouvelles.',
 'bar+binmesin':'Daniel savait que sa femme buvait et prenait le volant. C’était ça, son secret.',
 'basagri+kayikta':'Couchée tôt, disait-elle. À cette heure-là, elle était au hangar. Pendant dix ans, elle a menti à la mère de Kelsey en la regardant en face.',
 'boya+boyaci':'Après l’accident, ils ont fait repeindre la voiture. Ils voulaient cacher les traces.',
 'boya+satmis':'À peine Kelsey disparue, ils ont aussi vendu la voiture. Pour que personne n’y regarde de près.',
 'bot+takim':'Evan était dans le bus ce soir-là, et il s’est couché en rentrant. Ses bottes n’étaient même pas mouillées. Ce n’est pas lui.',
 'bisiklet+garajbos':'Au moment de l’accident, la voiture n’était pas au garage.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['Je crois que je m’approche. Mais il manque quelque chose.','Il y a quelque chose entre ces deux-là. Il me faut une preuve plus nette.','Je suis peut-être sur la bonne piste. Mais avec ça, personne ne me croirait.','Quelque chose me dit de continuer. Ces deux-là ne suffisent pas.','J’ai une idée, mais rien de sûr encore.'],
 yok:['Non, ça n’a aucun rapport.','Ça ne mène nulle part.','Je force. Je vais regarder autre chose.','Ça ne colle pas dans ma tête.','Peut-être, mais rien ne le montre.'],
 bos:['Je ne vois rien là-dedans.','Ça ne me dit rien.','Ça n’a pas l’air important.'],
 al:['Je garde ça en tête.','Ça peut me servir.','Ça va sur le tableau.','Je mets ça de côté.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('Ça, je l’ai déjà.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Tableau</h2><button class="ipb">Réfléchir</button></div><div class="ic">${S.kagit?'<button class="kgb">Le papier glissé sous la porte</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">Le tableau est vide. Si je touche dans le téléphone une ligne qui me semble importante, elle arrive ici.</p>'}${bagli.size?`<small style="margin-top:20px">Ce que j’ai compris</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'Je n’ai pas grand-chose. Je devrais encore fouiller le téléphone.':k.length>1?'Il y a deux choses que je ne comprends pas. Les réponses doivent être par ici.':'Il y a encore une chose que je ne comprends pas.'):'Pour l’instant, tout se tient.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Retour au tableau</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Retour au tableau':'Retour au téléphone').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('Ça va avec quoi ? <button class="atb">Enlever du tableau</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('Ça, je l’ai déjà compris.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('Rien d’autre ne me vient.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('La réponse est là, sous mes yeux, je le sens. J’y réfléchis encore un peu ?')}yanlis=0;sec=a;ciz('J’y reviens toujours. Qu’est-ce qui l’expliquerait ?')};
 ciz()}
const YER={basagri:'Qu’a dit Margaret de cette nuit-là ? La mère de Kelsey a dû écrire quelque chose après la police.',kayikta:'Où était chacun cette nuit-là ? La carte a tout gardé.',karakol:'Où allait Kelsey cette nuit-là ? Elle a dû le dire à quelqu’un.',garajnot:'Kelsey a peut-être noté ce qu’elle a vu.',boya:'Quelque chose m’échappe sur cette photo du garage.',golge:'Quelque chose m’échappe sur cette photo du garage.',bisiklet:'Il s’est passé quelque chose en ville ce jour-là. Je crois que j’ai vu un article.',para:'Pourquoi cet argent était-il dans le bocal ?',evde:'Où était chacun au moment de l’accident ? Je ferais bien de revoir la carte.',unutmus:'Kelsey était à la maison ce soir-là. Elle l’a peut-être raconté à sa meilleure amie.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

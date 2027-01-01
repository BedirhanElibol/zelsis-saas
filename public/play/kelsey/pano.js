/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['“önce karakola. sonra anlatırım”','Kelsey’den Cody’ye, 18 Kasım'],
 garajnot:['“görmedim desem uyuyamam”','Kelsey’nin notu, 12 Kasım'],
 hastane:['Adını vermeden hastaneyi aradı','Kelsey’nin notu, 15 Kasım'],
 duymasin:['“Yarın yalnız konuşalım. Margaret duymasın.”','Daniel, 8 Kasım'],
 unutmam:['“gidersen bunu hiç unutmam”','Evan, 18 Kasım'],
 cikma:['“Bu gece bir yere çıkma, üşütürsün.”','Margaret, 18 Kasım'],
 boya:['Kırık far, üstünde kırmızı boya','Garaj fotoğrafı, 12 Kasım'],
 golge:['Arkadaki kapıda duran biri','Garaj fotoğrafı, 12 Kasım'],
 mektup:['Dört aşk mektubu','Evan, 3 Kasım'],
 binmesin:['“Ben yokken Sophie arabaya binmesin.”','Daniel, 10 Kasım'],
 garajbos:['Garaj boştu, evde Kelsey ile Sophie vardı','11 Kasım, 20.15'],
 bisiklet:['Kırmızı bisikletli gence çarpan araç durmadı, 21.40','Gazete, 12 Kasım'],
 para:['“Gördüğünü sandığın şeyi unut.”','Adı silinmiş biri, 17 Kasım'],
 evde:['Margaret’in telefonu evde','Aile haritası, 11 Kasım, 21.40'],
 bar:['Araba 20.18 ile 21.32 arası barın önünde','Aile haritası, 11 Kasım'],
 uyudun:['“Uyudun mu?”','Daniel, 8 Kasım, 22.55'],
 iskelede:['“On buçukta iskelede olurum.”','Daniel, 18 Kasım'],
 haberi:['“annemin haberi yokmuş, sordum”','Evan, 18 Kasım'],
 nekarakol:['“ne karakolu ya”','Cody, 18 Kasım'],
 posta:['23.00’te posta kutusunda buluşacaklardı','Kelsey’den Cody’ye, 18 Kasım'],
 sure:['“cumaya kadar siz anlatın. yoksa ben anlatacağım”','Kelsey, 17 Kasım'],
 aramizda:['“Dün konuştuklarımız aramızda kalsın.”','Daniel, 10 Kasım'],
 iade:['400 doları geri koydu','Kavanoz fotoğrafı, 17 Kasım'],
 okul:['Ocakta okula dönecekti','Kelsey’nin notu, 29 Ekim'],
 takim:['Evan 21.38’de Dunmore’dan yola çıktı','Aile haritası, 11 Kasım'],
 dunmore:['Daniel’in telefonu Dunmore’da','Aile haritası, 11 Kasım, 21.40'],
 garajda:['Araba 21.47’de garaja girdi','Aile haritası, 11 Kasım'],
 fincan:['Kahve fincanında şarap vardı','Kurtardığım fotoğraf, 5 Kasım'],
 bot:['Evan’ın botları kupkuruydu','Kurtardığım fotoğraf, 12 Kasım'],
 anahtar:['Kayıkhanenin anahtarı yalnız Margaret’teydi','Kurtardığım fotoğraf, 8 Kasım'],
 uykusuz:['Daniel geceleri uyuyamıyordu','Kurtardığım fotoğraf, 10 Kasım'],
 boyaci:['Oto boyacı evi aramış','Aramalar, 16 Kasım'],
 arama:['Hastaneyle 4 dakika konuşmuş','Aramalar, 15 Kasım'],
 satmis:['Gümüş arabayı iki gün sonra satmışlar','Annesinin mesajı, 2019'],
 basagri:['Margaret: “Başım ağrıyordu, erkenden yattım.”','Annesinin mesajı, 20 Kasım 2016'],
 kayikta:['Margaret 23.12 ile 23.28 arası kayıkhanede','Aile haritası, 18 Kasım'],
 pencere:['“pencere tarafını sana ayırdım”','Jess, 9 Ocak 2017'],
 unutmus:['“margaret telefonunu mutfakta unutmuş”','Kelsey’den Jess’e, 11 Kasım, 21.05']};
const BAG={
 'okul+pencere':'Jess o odayı yine de tutmuş. Parasını tek başına ödemiş. Pencere tarafı boş kalsın diye.',
 'garajnot+karakol':'Kelsey evden kaçmıyormuş. Garajda gördüğü şeyi polise anlatacakmış.',
 'bisiklet+boya':'Bisiklet kırmızıydı, tampondaki boya da kırmızı. O çocuğa çarpan araba bu evin garajındaymış.',
 'golge+para':'Kapıdaki kişi Kelsey’nin ne gördüğünü biliyordu. Parayı da o koymuş olmalı, sussun diye.',
 'evde+unutmus':'Bir dakika. Evde olan Margaret değilmiş, telefonuymuş. O zaman arabayı kim sürüyordu?',
 'bisiklet+hastane':'Kelsey hastanedeki çocuğu merak ediyormuş. Her gün arayıp sormuş.',
 'bar+binmesin':'Daniel, karısının içip direksiyona geçtiğini biliyormuş. Sakladığı sır buymuş.',
 'basagri+kayikta':'Erkenden yattım demiş. O saatte kayıkhanedeymiş. On yıl boyunca Kelsey’nin annesinin yüzüne bakıp yalan söylemiş.',
 'boya+boyaci':'Kazadan sonra arabayı boyacıya vermişler. İzi kapatmaya çalışmışlar.',
 'boya+satmis':'Kelsey kaybolur kaybolmaz arabayı da satmışlar. Kimse yakından bakmasın diye.',
 'bot+takim':'Evan o akşam otobüsteydi, gelince de yatmış. Botları bile ıslanmamış. O değil.',
 'bisiklet+garajbos':'Kaza olduğunda araba garajda değilmiş.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['Yakın olduğumu düşünüyorum. Ama bir şey eksik.','Bunların arasında bir şey var. Daha açık bir kanıt lazım.','Doğru yerdeyim galiba. Ama bununla kimseyi inandıramam.','İçimden bir ses devam et diyor. Bu ikisi tek başına yetmez.','Aklıma bir şey geliyor ama henüz emin değilim.'],
 yok:['Hayır, bunların bir ilgisi yok.','Buradan bir şey çıkmıyor.','Zorluyorum galiba. Başka bir şeye bakayım.','Kafamda birleşmiyor.','Olabilir ama hiçbir şey bunu göstermiyor.'],
 bos:['Bunda bir şey göremiyorum.','Bu bana bir şey söylemiyor.','Önemli değil gibi.'],
 al:['Bunu aklımda tutayım.','Bu işime yarayabilir.','Bunu panoya koyayım.','Bir kenarda dursun.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('Bunu zaten almıştım.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Pano</h2><button class="ipb">Düşün</button></div><div class="ic">${S.kagit?'<button class="kgb">Kapının altından gelen kâğıt</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">Pano boş. Telefonda önemli gördüğüm satırlara dokunursam buraya gelir.</p>'}${bagli.size?`<small style="margin-top:20px">Çözdüklerim</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'Elimde pek bir şey yok. Telefona biraz daha bakmalıyım.':k.length>1?'Anlamadığım iki şey var. Cevapları bunların arasında olmalı.':'Anlamadığım bir şey daha var.'):'Şimdilik taşlar yerine oturdu.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Panoya dön</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Panoya devam et':'Telefona dön').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('Bunu neyle birleştirsem? <button class="atb">Panodan at</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('Bunu zaten çözmüştüm.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('Aklıma başka bir şey gelmiyor.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('Cevap zaten önümde duruyor, hissediyorum. Biraz daha düşünsem mi?')}yanlis=0;sec=a;ciz('Aklım hep buna takılıyor. Bunu ne açıklar?')};
 ciz()}
const YER={basagri:'Margaret o gece için ne demişti? Annesi polise gittikten sonra bir şey yazmış olmalı.',kayikta:'O gece kim nerede durmuştu? Harita hepsini yazıyor.',karakol:'Kelsey o gece nereye gidecekti? Birine söylemiş olmalı.',garajnot:'Kelsey gördüğü şeyi bir yere yazmış olabilir.',boya:'O garaj fotoğrafında gözümden bir şey kaçıyor.',golge:'O garaj fotoğrafında gözümden bir şey kaçıyor.',bisiklet:'O tarihte kasabada bir şey olmuştu. Bir haber görmüştüm sanki.',para:'O kavanozdaki para neden oradaydı?',evde:'Kaza saatinde kim neredeydi? Haritaya yeniden baksam iyi olur.',unutmus:'Kelsey o akşam evdeydi. Gördüklerini en yakın arkadaşına anlatmış olabilir.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

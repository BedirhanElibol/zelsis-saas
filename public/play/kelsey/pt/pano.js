/* Oyuncunun panosu: ipucu topla, ikisini birlestir. */
const IP={
 karakol:['“primeiro a delegacia. depois eu explico”','Da Kelsey para o Cody, 18 de novembro'],
 garajnot:['“se eu disser que não vi, não durmo mais”','Nota da Kelsey, 12 de novembro'],
 hastane:['Ligou para o hospital sem dizer o nome','Nota da Kelsey, 15 de novembro'],
 duymasin:['“Vamos conversar amanhã, só nós dois. A Margaret não pode ouvir.”','Daniel, 8 de novembro'],
 unutmam:['“se você for embora eu nunca vou esquecer”','Evan, 18 de novembro'],
 cikma:['“Não saia hoje à noite, você vai se resfriar.”','Margaret, 18 de novembro'],
 boya:['Farol quebrado, com tinta vermelha','Foto da garagem, 12 de novembro'],
 golge:['Alguém parado na porta dos fundos','Foto da garagem, 12 de novembro'],
 mektup:['Quatro cartas de amor','Evan, 3 de novembro'],
 binmesin:['“A Sophie não entra no carro quando eu não estiver.”','Daniel, 10 de novembro'],
 garajbos:['A garagem estava vazia, Kelsey e Sophie estavam em casa','11 de novembro, 20:15'],
 bisiklet:['Carro atropela jovem de bicicleta vermelha e foge, 21:40','Jornal, 12 de novembro'],
 para:['“Esqueça o que você acha que viu.”','Alguém, nome apagado, 17 de novembro'],
 evde:['O celular da Margaret está em casa','Mapa da família, 11 de novembro, 21:40'],
 bar:['O carro ficou na frente do bar das 20:18 às 21:32','Mapa da família, 11 de novembro'],
 uyudun:['“Está dormindo?”','Daniel, 8 de novembro, 22:55'],
 iskelede:['“Às dez e meia vou estar no píer.”','Daniel, 18 de novembro'],
 haberi:['“perguntei, minha mãe não sabia”','Evan, 18 de novembro'],
 nekarakol:['“que delegacia”','Cody, 18 de novembro'],
 posta:['Eles iam se encontrar na caixa de correio às 23:00','Da Kelsey para o Cody, 18 de novembro'],
 sure:['“vocês têm até sexta pra contar. senão eu conto”','Kelsey, 17 de novembro'],
 aramizda:['“O que conversamos ontem fica entre nós.”','Daniel, 10 de novembro'],
 iade:['Ela devolveu os 400 dólares','Foto do pote, 17 de novembro'],
 okul:['Em janeiro ela ia voltar para a faculdade','Nota da Kelsey, 29 de outubro'],
 takim:['O Evan saiu de Dunmore às 21:38','Mapa da família, 11 de novembro'],
 dunmore:['O celular do Daniel está em Dunmore','Mapa da família, 11 de novembro, 21:40'],
 garajda:['O carro entrou na garagem às 21:47','Mapa da família, 11 de novembro'],
 fincan:['Tinha vinho na caneca de café','Uma foto que eu salvei, 5 de novembro'],
 bot:['As botas do Evan estavam sequinhas','Uma foto que eu salvei, 12 de novembro'],
 anahtar:['Só a Margaret tinha a chave da casa de barcos','Uma foto que eu salvei, 8 de novembro'],
 uykusuz:['O Daniel não conseguia dormir à noite','Uma foto que eu salvei, 10 de novembro'],
 boyaci:['Uma oficina de pintura ligou para a casa','Chamadas, 16 de novembro'],
 arama:['Ela falou 4 minutos com o hospital','Chamadas, 15 de novembro'],
 satmis:['Venderam o carro prata dois dias depois','Mensagem da mãe dela, 2019'],
 basagri:['Margaret: “Eu estava com dor de cabeça, fui dormir cedo.”','Mensagem da mãe dela, 20 de novembro de 2016'],
 kayikta:['A Margaret ficou na casa de barcos das 23:12 às 23:28','Mapa da família, 18 de novembro'],
 pencere:['“deixei o lado da janela pra você”','Jess, 9 de janeiro de 2017'],
 unutmus:['“margaret esqueceu o celular na cozinha”','Da Kelsey para a Jess, 11 de novembro, 21:05']};
const BAG={
 'okul+pencere':'A Jess ficou com o quarto mesmo assim. Pagou sozinha, para o lado da janela continuar vazio.',
 'garajnot+karakol':'A Kelsey não estava fugindo de casa. Ia contar à polícia o que viu na garagem.',
 'bisiklet+boya':'A bicicleta era vermelha, a tinta no para-choque também. O carro que atropelou aquele garoto estava na garagem desta casa.',
 'golge+para':'A pessoa na porta sabia o que a Kelsey tinha visto. O dinheiro também deve ter vindo dela, para a Kelsey ficar calada.',
 'evde+unutmus':'Espera. Quem estava em casa não era a Margaret, era o celular dela. Então quem estava dirigindo o carro?',
 'bisiklet+hastane':'A Kelsey estava preocupada com o garoto do hospital. Ligava todo dia para perguntar.',
 'bar+binmesin':'O Daniel sabia que a mulher bebia e dirigia. Era esse o segredo dele.',
 'basagri+kayikta':'Disse que foi dormir cedo. Naquela hora ela estava na casa de barcos. Passou dez anos mentindo na cara da mãe da Kelsey.',
 'boya+boyaci':'Depois do acidente, levaram o carro para pintar. Tentaram esconder as marcas.',
 'boya+satmis':'Assim que a Kelsey sumiu, venderam o carro também. Para ninguém olhar de perto.',
 'bot+takim':'O Evan estava no ônibus naquela noite, chegou e foi dormir. As botas nem molharam. Não foi ele.',
 'bisiklet+garajbos':'Na hora do acidente, o carro não estava na garagem.'};
/* oyuncunun ic sesi. Ayni cumle ust uste gelmez */
const DER={yakin:['Acho que estou perto. Mas falta alguma coisa.','Tem algo entre essas duas. Preciso de uma prova mais clara.','Talvez eu esteja no caminho certo. Mas com isso ninguém acredita em mim.','Algo me diz para continuar. Só essas duas não bastam.','Estou tendo uma ideia, mas ainda não tenho certeza.'],
 yok:['Não, uma coisa não tem a ver com a outra.','Daqui não sai nada.','Estou forçando. Vou olhar outra coisa.','Não se encaixa na minha cabeça.','Pode ser, mas nada mostra isso.'],
 bos:['Não vejo nada aqui.','Isso não me diz nada.','Não parece importante.'],
 al:['Vou guardar isso na cabeça.','Isso pode me servir.','Isso vai para o mural.','Vou deixar isso separado.']};
let sonDer='';const der=k=>{const L=DER[k].filter(x=>x!=sonDer);return sonDer=L[Math.random()*L.length|0]};
/* dogru yolda ama yetmeyen ciftler */
const YAKIN=new Set(['bar+unutmus','bar+evde','boya+garajnot','boya+para','garajnot+golge','para+sure','iade+para','hastane+karakol','boya+garajda','bisiklet+garajda','bisiklet+garajnot','boya+garajbos','golge+haberi','bar+bisiklet','karakol+para','bisiklet+para','boyaci+garajda','boyaci+satmis','anahtar+kayikta','fincan+binmesin','uykusuz+duymasin','duymasin+uykusuz']);
/* ayni sonuca cikan baska dogru ciftler */
const ES={'golge+sure':'golge+para','karakol+sure':'garajnot+karakol','aramizda+bar':'bar+binmesin','binmesin+fincan':'bar+binmesin','bar+fincan':'bar+binmesin','arama+bisiklet':'bisiklet+hastane','arama+hastane':'bisiklet+hastane'};
const elde=new Set(),bagli=new Set();
const ipSakla=()=>{try{localStorage['lily-ip']=[...elde].join();localStorage['lily-bag']=[...bagli].join()}catch{}};
const ipYukle=()=>{elde.clear();bagli.clear();try{(localStorage['lily-ip']||'').split(',').forEach(x=>IP[x]&&elde.add(x));(localStorage['lily-bag']||'').split(',').forEach(x=>BAG[x]&&bagli.add(x))}catch{}};
const ipSil=()=>{elde.clear();bagli.clear();ipSakla()};
function topla(id,sessiz){if(elde.has(id))return serit('Esse eu já peguei.',1800);elde.add(id);ipSakla();if(sessiz)return;ton(660,.1,.07);ton(880,.18,.07,.09);serit(der('al'),2200)}
/* dokunulabilir satir: id varsa ipucudur, yoksa oyuncu bakar ve gecer */
const sat=(id,h,c='')=>`<button class="stz ${c} ${id&&elde.has(id)?'al2':''}" data-ip="${id||''}">${h}</button>`;
$('#e').addEventListener('click',e=>{const b=e.target.closest('[data-ip]');if(!b)return;const id=b.dataset.ip;if(id){topla(id);b.classList.add('al2')}else{b.classList.remove('yok');void b.offsetWidth;b.classList.add('yok');ton(190,.09,.04);serit(der('bos'),1800)}});

/* pano ekrani. gerek: bu bolumde kurulmasi gereken baglar. don(): geri */
let yanlis=0,ipK='';
function pano(gerek,don){let sec=null;const kalan=()=>gerek.filter(g=>!bagli.has(g));
 const ciz=(msg,iyi)=>{const L=[...elde].reverse(),k=kalan();
  ek('uyg pno',st()+`<div class="bas">${geri}<h2>Mural</h2><button class="ipb">Pensar</button></div><div class="ic">${S.kagit?'<button class="kgb">O papel que veio por baixo da porta</button>':''}${L.length?`<div class="krl">${L.map(i=>`<button class="kr2 ${sec==i?'sc':''}" data-id="${i}">${IP[i][0]}<small>${IP[i][1]}</small></button>`).join('')}</div>`:'<p style="padding:30px 0;color:#cfc9bd">O mural está vazio. Se eu tocar no celular em uma linha que parece importante, ela vem para cá.</p>'}${bagli.size?`<small style="margin-top:20px">O que eu descobri</small>${[...bagli].reverse().map(b=>`<p class="bgl">${BAG[b]}</p>`).join('')}`:''}</div><div class="dus ics ${iyi?'iyi':''}">${msg||(k.length?(L.length<2?'Não tenho muita coisa. Preciso olhar mais o celular.':k.length>1?'Tem duas coisas que eu não entendo. As respostas devem estar por aqui.':'Tem mais uma coisa que eu não entendo.'):'Por enquanto, tudo se encaixa.')}${iyi?`<div class="al" style="margin-top:14px"></div>`:''}</div>`);
  $('.g').onclick=don;$('.ipb').onclick=ipucu;if($('.kgb'))$('.kgb').onclick=()=>{notCiz();$('.al').innerHTML='<button class="dg">Voltar ao mural</button>';$('.al button').onclick=()=>ciz()};if($('.atb'))$('.atb').onclick=()=>{elde.delete(sec);ipSakla();sec=null;ciz()};if(iyi)tikla('.al',k.length?'Voltar ao mural':'Voltar ao celular').then(()=>k.length?ciz():don());
  $$('.kr2').forEach(b=>b.onclick=()=>{const i=b.dataset.id;ton(420,.07,.05);if(!sec){sec=i;return ciz('Isso combina com o quê? <button class="atb">Tirar do mural</button>')}if(sec==i){sec=null;return ciz()}
   let q=[sec,i].sort().join('+');const q0=q;q=ES[q]||q;sec=null;if(bagli.has(q))return ciz('Isso eu já resolvi.');
   if(BAG[q]){yanlis=0;bagli.add(q);ipSakla();titre(200);[392,523,659,784].forEach((f,n)=>ton(f,.5,.07,n*.11));return ciz(BAG[q],1)}
   yanlis++;ton(200,.2,.06);ciz(YAKIN.has(q0)?der('yakin'):der('yok'))})};
 const ipucu=()=>{const k=kalan()[0]||Object.keys(BAG).find(b=>!bagli.has(b)&&b.split('+').every(x=>elde.has(x)));if(!k)return ciz('Não me vem mais nada.');const[a,b]=k.split('+'),yok=[a,b].find(x=>!elde.has(x));sec=null;
  if(yok)return ciz(YER[yok]);if(ipK!=k){ipK=k;return ciz('A resposta está bem na minha frente, eu sinto. Penso mais um pouco?')}yanlis=0;sec=a;ciz('Sempre volto a isso. O que explicaria?')};
 ciz()}
const YER={basagri:'O que a Margaret disse daquela noite? A mãe da Kelsey deve ter escrito alguma coisa depois da polícia.',kayikta:'Onde cada um parou naquela noite? O mapa registra tudo.',karakol:'Aonde a Kelsey ia naquela noite? Deve ter contado a alguém.',garajnot:'A Kelsey pode ter anotado o que viu.',boya:'Tem alguma coisa naquela foto da garagem que eu não estou vendo.',golge:'Tem alguma coisa naquela foto da garagem que eu não estou vendo.',bisiklet:'Aconteceu alguma coisa na cidade naquele dia. Acho que vi uma notícia.',para:'Por que aquele dinheiro estava no pote?',evde:'Onde cada um estava na hora do acidente? É melhor olhar o mapa de novo.',unutmus:'A Kelsey estava em casa naquela noite. Pode ter contado para a melhor amiga.'};

/* serbest gezinti: gerek'teki baglar kurulana kadar oyuncu istedigi yere bakar */
function serbest(asama,liste,gerek,dus,yeni=[]){const p=soz(),tam=()=>gerek.every(g=>bagli.has(g)),bak=new Set();let ilk=1;
 const ev=()=>{if(tam())return p.bitir();const hazir=gerek.some(g=>!bagli.has(g)&&g.split('+').every(x=>elde.has(x)));
  ek('ana',st()+`<div class="apps">${liste.map(k=>`<button data-k="${k}"><i class="${''}" style="background:${AD[k][1]}"><svg viewBox="0 0 24 24">${I[k]}</svg></i>${AD[k][0]}</button>`).join('')}</div>${ilk&&dus?`<div class="dus" style="margin-top:auto">${dus}</div>`:''}`);ilk=0;
  $$('.apps button').forEach(b=>b.onclick=()=>{const k=b.dataset.k;bak.add(k);ton(500,.08,.04);k=='pano'?pano(gerek,ev):yan(k,()=>ev(),asama)})};
 ev();if(OTO)(async()=>{/* gereken her ipucu gercekten bu asamada bulunabiliyor mu, sonra panoda gercek dokunusla bagla */
  const h=liste.filter(k=>k!='pano').map(k=>icerik(k,asama)).join('');for(const g of gerek)for(const x of g.split('+')){if(!elde.has(x)&&!h.includes(`data-ip="${x}"`))throw Error('bulunamaz: '+x);elde.add(x)}
  for(const g of gerek){if(bagli.has(g))continue;pano(gerek,ev);for(const x of g.split('+')){await bekle(300);$(`.kr2[data-id=${x}]`).click()}await bekle(600);$('.al button')?.click();await bekle(300)}ev()})();
 return p}

// Copy of the game pages in the six languages the game ships in. The store listings use the same texts.
export type GameCopy = {
  name: string; soon: string; phones: string; free: string; first: string; board: string; privacy: string;
  scanner: string; langs: string; title: string; headline: string; intro: string; how: string; narrator: string;
  phoneList: { name: string; text: string }[]; price: string; content: string; captions: string[];
};

export const GAME_LANGS = ['en', 'tr', 'de', 'es', 'fr', 'pt'] as const;
export type GameLang = (typeof GAME_LANGS)[number];

export const gamePath = (lang: GameLang): string => (lang === 'en' ? '/' : `/${lang}`);

export const GAME_COPY: Record<GameLang, GameCopy> = {
  "en": {
    "name": "English",
    "soon": "Coming soon to Google Play and the App Store",
    "phones": "Four phones",
    "free": "Free from start to finish",
    "first": "First chapter free",
    "board": "How you find out",
    "privacy": "Privacy policy",
    "scanner": "Looking for the Zelsis code scanner?",
    "langs": "Language",
    "title": "Zelsis: a mystery game inside a dead woman’s phone",
    "headline": "A dead woman’s phone. You are alone with it. Work out what happened to her.",
    "intro": "You have a phone that belonged to someone who died or disappeared. Nobody is going to explain anything to you. Read the messages, look through the photos, play the voice recordings, and work out what happened.",
    "how": "Pin what you find to a board and decide which pieces belong together. Some nights you will have to hold your breath behind a car, or cross a corridor only while the machines are loud. There are no codes to crack and nothing to type. If you get lost, you can ask for a hint. Otherwise the game leaves you alone.",
    "narrator": "A narrator reads the story, with subtitles. Play with headphones if you can.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "It spent ten years inside a wall. You charged it, and then there was a knock at the door."
      },
      {
        "name": "Carla",
        "text": "It was in a locked car by the lake. Someone is coming to get it."
      },
      {
        "name": "Stan",
        "text": "Your old teacher died and you went to stop his clocks. One of his last photos was taken from the window."
      },
      {
        "name": "Fabian",
        "text": "A passenger left it on your back seat. At night he went into empty buildings and recorded the silence."
      }
    ],
    "price": "Kelsey’s story is free from start to finish. Every other story opens with a free first chapter, and the rest is a single purchase that stays yours. No ads, no account, and you can play without a connection.",
    "content": "The stories deal with death, stalking and violence. Nothing graphic is shown.",
    "captions": [
      "Her phone spent ten years inside a wall",
      "Someone is coming. Get down.",
      "Who walks through his house at night?",
      "Only move while it’s loud",
      "Pin it up. Decide for yourself.",
      "Which phone do you pick up?"
    ]
  },
  "tr": {
    "name": "Türkçe",
    "soon": "Yakında Google Play ve App Store’da",
    "phones": "Dört telefon",
    "free": "Baştan sona ücretsiz",
    "first": "İlk bölüm ücretsiz",
    "board": "Nasıl bulacaksın",
    "privacy": "Gizlilik politikası",
    "scanner": "Zelsis kod tarayıcısını mı arıyorsun?",
    "langs": "Dil",
    "title": "Zelsis: ölen birinin telefonunda geçen gizem oyunu",
    "headline": "Ölen birinin telefonu elinde ve yalnızsın. Başına ne geldiğini bul.",
    "intro": "Elinde ölen ya da kaybolan birinin telefonu var. Kimse sana bir şey anlatmayacak. Mesajları oku, fotoğraflara bak, ses kayıtlarını dinle ve ne olduğunu kendin bul.",
    "how": "Bulduklarını panoya as, hangisinin hangisine bağlandığına sen karar ver. Bazı geceler bir arabanın arkasında nefesini tutacak, bir koridoru yalnızca makineler çalışırken geçeceksin. Kırılacak şifre, yazılacak cevap yok. Takılırsan ipucu isteyebilirsin. İstemezsen oyun sana karışmaz.",
    "narrator": "Hikâyeyi bir anlatıcı okur, altyazısı da var. Mümkünse kulaklıkla oyna.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "On yıl boyunca bir duvarın içindeydi. Sen şarja taktın, sonra kapı çaldı."
      },
      {
        "name": "Carla",
        "text": "Göl kenarında, kilitli bir arabanın içindeydi. Biri onu almaya geliyor."
      },
      {
        "name": "Stan",
        "text": "Ustan öldü, saatlerini durdurmaya gittin. Son fotoğraflarından biri pencereden çekilmiş."
      },
      {
        "name": "Fabian",
        "text": "Bir yolcun arka koltukta unuttu. Geceleri boş binalara girip sessizliği kaydediyordu."
      }
    ],
    "price": "Kelsey’nin hikâyesi baştan sona ücretsiz. Öbür hikâyelerin ilk bölümü ücretsiz, kalanını bir kez alırsın ve hep sende kalır. Reklam yok, hesap açmak yok, internetsiz de oynanır.",
    "content": "Hikâyelerde ölüm, takip edilme ve şiddet konusu geçer. Kanlı görüntü yoktur.",
    "captions": [
      "Telefonu on yıl bir duvarın içindeydi",
      "Biri geliyor. Eğil.",
      "Geceleri evinde kim geziyor?",
      "Yalnızca gürültü varken yürü",
      "Panoya as. Kararı sen ver.",
      "Hangi telefonu alacaksın?"
    ]
  },
  "de": {
    "name": "Deutsch",
    "soon": "Bald bei Google Play und im App Store",
    "phones": "Vier Handys",
    "free": "Komplett kostenlos",
    "first": "Erstes Kapitel kostenlos",
    "board": "So findest du es heraus",
    "privacy": "Datenschutz (Englisch)",
    "scanner": "Du suchst den Code-Scanner von Zelsis?",
    "langs": "Sprache",
    "title": "Zelsis: ein Krimispiel im Handy einer Toten",
    "headline": "Das Handy einer Toten, und du bist allein damit. Finde heraus, was geschah.",
    "intro": "Du hast das Handy von jemandem, der gestorben oder verschwunden ist. Niemand wird dir etwas erklären. Lies die Nachrichten, sieh dir die Fotos an, hör die Aufnahmen und finde heraus, was passiert ist.",
    "how": "Häng deine Funde an eine Pinnwand und entscheide, was zusammengehört. In manchen Nächten hältst du hinter einem Auto den Atem an oder gehst nur durch einen Flur, solange die Maschinen laut sind. Du musst keine Codes knacken und nichts eintippen. Wenn du nicht weiterkommst, kannst du um einen Hinweis bitten. Sonst lässt dich das Spiel in Ruhe.",
    "narrator": "Ein Erzähler liest die Geschichte vor, mit Untertiteln. Spiel am besten mit Kopfhörern.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "Es steckte zehn Jahre in einer Wand. Du hast es geladen, dann klopfte es an der Tür."
      },
      {
        "name": "Carla",
        "text": "Es lag in einem verschlossenen Auto am See. Jemand kommt, um es zu holen."
      },
      {
        "name": "Stan",
        "text": "Dein alter Meister ist tot, du solltest seine Uhren anhalten. Eines seiner letzten Fotos ist aus dem Fenster aufgenommen."
      },
      {
        "name": "Fabian",
        "text": "Ein Fahrgast hat es auf deiner Rückbank vergessen. Nachts ging er in leere Gebäude und nahm die Stille auf."
      }
    ],
    "price": "Kelseys Geschichte ist komplett kostenlos. Bei allen anderen ist das erste Kapitel kostenlos, den Rest kaufst du einmal und behältst ihn. Keine Werbung, kein Konto, spielbar ohne Internet.",
    "content": "Die Geschichten handeln von Tod, Stalking und Gewalt. Blutige Bilder gibt es nicht.",
    "captions": [
      "Ihr Handy steckte zehn Jahre in einer Wand",
      "Da kommt jemand. Duck dich.",
      "Wer geht nachts durch sein Haus?",
      "Geh nur, solange es laut ist",
      "Häng es auf. Entscheide selbst.",
      "Welches Handy nimmst du?"
    ]
  },
  "es": {
    "name": "Español",
    "soon": "Muy pronto en Google Play y el App Store",
    "phones": "Cuatro teléfonos",
    "free": "Gratis de principio a fin",
    "first": "Primer capítulo gratis",
    "board": "Cómo lo averiguas",
    "privacy": "Privacidad (en inglés)",
    "scanner": "¿Buscas el escáner de código de Zelsis?",
    "langs": "Idioma",
    "title": "Zelsis: un juego de misterio en el teléfono de una muerta",
    "headline": "Tienes el teléfono de una mujer muerta y estás a solas. Averigua qué pasó.",
    "intro": "Tienes el teléfono de alguien que murió o desapareció. Nadie va a explicarte nada. Lee los mensajes, mira las fotos, escucha las grabaciones y averigua qué pasó.",
    "how": "Cuelga en un tablón lo que encuentres y decide qué piezas van juntas. Algunas noches tendrás que aguantar la respiración detrás de un coche o cruzar un pasillo solo mientras suenan las máquinas. No hay códigos que descifrar ni nada que escribir. Si te pierdes, puedes pedir una pista. Si no, el juego te deja en paz.",
    "narrator": "Un narrador lee la historia, con subtítulos. Mejor con auriculares.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "Pasó diez años dentro de una pared. Lo cargaste y entonces llamaron a la puerta."
      },
      {
        "name": "Carla",
        "text": "Estaba en un coche cerrado, junto al lago. Alguien viene a buscarlo."
      },
      {
        "name": "Stan",
        "text": "Tu maestro murió y fuiste a parar sus relojes. Una de sus últimas fotos está hecha desde la ventana."
      },
      {
        "name": "Fabian",
        "text": "Un pasajero lo dejó en tu asiento de atrás. De noche entraba en edificios vacíos y grababa el silencio."
      }
    ],
    "price": "La historia de Kelsey es gratis de principio a fin. Las demás tienen el primer capítulo gratis, y el resto se compra una sola vez y es tuyo para siempre. Sin anuncios, sin cuenta y sin necesidad de conexión.",
    "content": "Las historias tratan de muerte, acoso y violencia. No se muestran imágenes explícitas.",
    "captions": [
      "Su teléfono pasó diez años en una pared",
      "Viene alguien. Agáchate.",
      "¿Quién anda por su casa de noche?",
      "Camina solo cuando haya ruido",
      "Cuélgalo. Decide tú.",
      "¿Qué teléfono eliges?"
    ]
  },
  "fr": {
    "name": "Français",
    "soon": "Bientôt sur Google Play et l’App Store",
    "phones": "Quatre téléphones",
    "free": "Entièrement gratuit",
    "first": "Premier chapitre gratuit",
    "board": "Comment tu trouves",
    "privacy": "Confidentialité (en anglais)",
    "scanner": "Tu cherches le scanner de code Zelsis ?",
    "langs": "Langue",
    "title": "Zelsis : un jeu de mystère dans le téléphone d’une morte",
    "headline": "Le téléphone d’une morte, et personne avec toi. Trouve ce qui lui est arrivé.",
    "intro": "Tu as entre les mains le téléphone de quelqu’un qui est mort ou qui a disparu. Personne ne va t’expliquer quoi que ce soit. Lis les messages, regarde les photos, écoute les enregistrements et trouve ce qui s’est passé.",
    "how": "Accroche ce que tu trouves à un tableau et décide ce qui va ensemble. Certaines nuits, il faudra retenir ton souffle derrière une voiture, ou traverser un couloir seulement quand les machines font du bruit. Aucun code à casser, rien à taper. Si tu es perdu, tu peux demander un indice. Sinon, le jeu te laisse tranquille.",
    "narrator": "Un narrateur lit l’histoire, avec des sous-titres. Joue avec un casque si tu peux.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "Il a passé dix ans dans un mur. Tu l’as rechargé, puis on a frappé à la porte."
      },
      {
        "name": "Carla",
        "text": "Il était dans une voiture verrouillée, au bord du lac. Quelqu’un vient le chercher."
      },
      {
        "name": "Stan",
        "text": "Ton vieux maître est mort et il fallait arrêter ses horloges. Une de ses dernières photos a été prise de la fenêtre."
      },
      {
        "name": "Fabian",
        "text": "Un passager l’a oublié sur ta banquette arrière. La nuit, il entrait dans des bâtiments vides pour enregistrer le silence."
      }
    ],
    "price": "L’histoire de Kelsey est entièrement gratuite. Pour les autres, le premier chapitre est gratuit et la suite s’achète une seule fois, pour toujours. Pas de publicité, pas de compte, et on peut jouer sans connexion.",
    "content": "Les histoires parlent de mort, de harcèlement et de violence. Aucune image sanglante.",
    "captions": [
      "Son téléphone a passé dix ans dans un mur",
      "Quelqu’un arrive. Baisse-toi.",
      "Qui marche chez lui la nuit ?",
      "N’avance que quand il y a du bruit",
      "Accroche-le. C’est toi qui décides.",
      "Quel téléphone prends-tu ?"
    ]
  },
  "pt": {
    "name": "Português",
    "soon": "Em breve no Google Play e na App Store",
    "phones": "Quatro celulares",
    "free": "Grátis do começo ao fim",
    "first": "Primeiro capítulo grátis",
    "board": "Como você descobre",
    "privacy": "Privacidade (em inglês)",
    "scanner": "Procurando o scanner de código da Zelsis?",
    "langs": "Idioma",
    "title": "Zelsis: um jogo de mistério no celular de uma mulher morta",
    "headline": "O celular de uma mulher morta, e você sozinho com ele. Descubra o que houve.",
    "intro": "Você está com o celular de alguém que morreu ou desapareceu. Ninguém vai te explicar nada. Leia as mensagens, olhe as fotos, ouça as gravações e descubra o que aconteceu.",
    "how": "Prenda no quadro o que encontrar e decida o que combina com o quê. Em algumas noites você vai prender a respiração atrás de um carro, ou atravessar um corredor só enquanto as máquinas fazem barulho. Não há códigos para quebrar nem nada para digitar. Se você se perder, pode pedir uma dica. Senão, o jogo deixa você em paz.",
    "narrator": "Um narrador lê a história, com legendas. Jogue com fones, se puder.",
    "phoneList": [
      {
        "name": "Kelsey",
        "text": "Passou dez anos dentro de uma parede. Você carregou, e aí bateram na porta."
      },
      {
        "name": "Carla",
        "text": "Estava num carro trancado, na beira do lago. Alguém está vindo buscar."
      },
      {
        "name": "Stan",
        "text": "Seu mestre morreu e você foi parar os relógios dele. Uma das últimas fotos foi tirada da janela."
      },
      {
        "name": "Fabian",
        "text": "Um passageiro esqueceu no seu banco de trás. À noite ele entrava em prédios vazios e gravava o silêncio."
      }
    ],
    "price": "A história de Kelsey é grátis do começo ao fim. As outras têm o primeiro capítulo grátis, e o resto é uma compra única que fica com você para sempre. Sem anúncios, sem conta, e dá para jogar sem internet.",
    "content": "As histórias falam de morte, perseguição e violência. Não há imagens explícitas.",
    "captions": [
      "O celular dela passou dez anos numa parede",
      "Tem alguém vindo. Abaixe-se.",
      "Quem anda pela casa dele à noite?",
      "Só ande quando houver barulho",
      "Prenda no quadro. Você decide.",
      "Qual celular você pega?"
    ]
  }
};

import Image from 'next/image';
import Link from 'next/link';
import { Caveat, Gloock } from 'next/font/google';
import { OldHomeHash } from '@/components/game/OldHomeHash';
import { PlayKelsey } from '@/components/game/PlayKelsey';
import { Scene } from '@/components/game/Scene';
import { GAME_COPY, GAME_LANGS, gamePath, type GameLang } from '@/data/game-copy';
import { CONTACT_EMAIL } from '@/lib/contact';
import s from './game.module.css';

const display = Gloock({ weight: '400', subsets: ['latin', 'latin-ext'], variable: '--font-game-display' });
const hand = Caveat({ weight: '600', subsets: ['latin', 'latin-ext'], variable: '--font-game-hand' });

/** Two renders of the same place per story: empty, then not empty. Same order as phoneList. */
const SCENES = [['k0', 'k1'], ['c0', 'c1'], ['s0', 's1'], ['f0', 'f1']] as const;

const sentences = (text: string) => text.split(/(?<=[.!?]) /);

function Shot({ id, className = '', eager }: { id: string; className?: string; eager?: boolean }) {
  return <Image src={`/game/scene-${id}.webp`} alt="" fill unoptimized priority={eager} className={`object-cover ${className}`} />;
}

/** Home page of the game, one per language. Static: no data is read or stored. */
export function GameHome({ lang }: { lang: GameLang }) {
  const c = GAME_COPY[lang];
  const [first, ...rest] = sentences(c.headline);
  const [pin, nights, codes] = sentences(c.how);
  const playProps = { lang, play: c.play, close: c.close, title: c.owner };
  const playButton = `${s.play} inline-flex min-h-14 items-center rounded-full px-8 text-lg font-bold`;

  return (
    <div lang={lang === 'pt' ? 'pt-BR' : lang} className={`${s.page} ${display.variable} ${hand.variable}`}>
      <OldHomeHash />

      <section className={`relative isolate flex min-h-svh flex-col overflow-hidden ${s.grain}`}>
        <div aria-hidden className={`absolute inset-0 -z-10 ${s.drift}`}><Shot id="ev" eager className="object-[70%_50%]" /></div>
        <div aria-hidden className={`absolute inset-0 -z-10 bg-[#04070b] ${s.blackout}`} />
        <div aria-hidden className="absolute inset-0 -z-10 bg-[linear-gradient(0deg,#070606,#07060666_45%,#07060699)]" />

        <header className="relative z-10 flex flex-wrap items-center justify-between gap-x-8 px-6 pt-5 lg:px-14">
          <span className={`text-3xl ${s.display}`}>Zelsis</span>
          <nav aria-label={c.langs} className="flex flex-wrap gap-x-4 text-sm">
            {GAME_LANGS.map((l) => (
              <Link key={l} href={gamePath(l)} lang={l} aria-current={l === lang ? 'page' : undefined} className={`inline-flex min-h-11 items-center hover:text-white ${l === lang ? 'text-[#f3b63f]' : ''}`}>
                {GAME_COPY[l].name}
              </Link>
            ))}
          </nav>
        </header>

        <div className="relative z-10 grid flex-1 items-center gap-12 px-6 py-10 lg:grid-cols-[1fr_auto] lg:gap-20 lg:px-14">
          <div className="lg:self-end lg:pb-10">
            <h1 className={s.display}>
              <span className="block max-w-[13ch] text-[clamp(2.9rem,6.6vw,6.8rem)] leading-[0.98] text-balance">{first}</span>{' '}
              <span className="mt-5 block max-w-xl text-2xl leading-snug text-[#d8d0c2] lg:text-3xl">{rest.join(' ')}</span>
            </h1>
            <div className="mt-8 flex flex-wrap items-center gap-x-8 gap-y-4">
              <PlayKelsey {...playProps} className={playButton} />
              <p>{c.soon}</p>
            </div>
          </div>

          <div className={`mx-auto lg:mr-10 ${s.buzz}`}>
            <PlayKelsey {...playProps} className={`${s.phone} flex h-[31rem] w-60 cursor-pointer flex-col overflow-hidden px-3 pt-14 pb-5 text-left lg:h-[min(36rem,74svh)] lg:w-[17.5rem]`}>
              <span aria-hidden className="block text-center text-6xl font-light tracking-tight text-white">01:12</span>
              <span className="mt-1 block text-center text-sm text-[#b7c4ce]">{c.owner}</span>
              <span className="mt-auto grid gap-2">
                {c.lock.slice(1).map((m, i) => (
                  <span key={m} className={`block rounded-2xl bg-[#1c2831] px-4 py-3 text-[#e8eef2] ${s.msg}`} style={{ animationDelay: `${0.9 + i * 1.3}s` }}>
                    <b className="block text-sm text-[#9db4c4]">{c.lock[0]}</b>{m}
                  </span>
                ))}
              </span>
              <span className="mt-5 block text-center text-sm text-[#b7c4ce]">{c.unread}</span>
            </PlayKelsey>
          </div>
        </div>
      </section>

      <section aria-label={c.phones}>
        <ul>
          {c.phoneList.map((p, i) => {
            const flip = i % 2 === 1;
            return (
              <Scene key={p.name} flip={flip}>
                <div aria-hidden className={`absolute inset-0 lg:w-[72%] ${flip ? 'lg:right-auto' : 'lg:left-auto'}`}>
                  <Shot id={SCENES[i][0]} className="object-[50%_62%]" />
                  <div className={`absolute inset-0 ${s.after}`}><Shot id={SCENES[i][1]} className="object-[50%_62%]" /></div>
                  <div className={`absolute inset-0 ${s.fade}`} />
                </div>
                <div className={`relative z-10 flex h-full flex-col justify-end px-6 pb-14 lg:justify-center lg:px-14 lg:pb-0 ${flip ? 'lg:ml-auto lg:w-[46%]' : 'lg:w-[46%]'}`}>
                  <h2 className={`w-fit -rotate-3 bg-[#e9dfc8] px-4 pt-0.5 pb-1 text-3xl text-[#2b2118] ${s.hand}`}>{p.name}</h2>
                  <p className={`mt-6 text-[clamp(1.75rem,3.4vw,3.4rem)] leading-[1.12] text-pretty ${s.display}`}>{p.text}</p>
                  <p className="mt-6 text-lg text-[#f3b63f]">{i === 0 ? c.free : c.first}</p>
                </div>
              </Scene>
            );
          })}
        </ul>
      </section>

      <section className={`relative z-10 overflow-hidden bg-[#1b110a] bg-[url(/game/wood.webp)] bg-cover px-6 py-24 lg:px-14 lg:py-32`}>
        <h2 className={`max-w-[14ch] text-[clamp(2.4rem,5vw,4.8rem)] leading-none ${s.display}`}>{c.board}</h2>
        <div className="relative mx-auto mt-16 max-w-6xl">
          <svg aria-hidden viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 hidden h-full w-full lg:block">
            <path d="M16 2 L50 8 L84 1 L82 54 L50 60 L17 55 Z M50 8 L17 55 M50 8 L82 54" fill="none" stroke="#c0331f" strokeWidth="2" vectorEffect="non-scaling-stroke" />
          </svg>
          <ul className="relative grid gap-x-16 gap-y-14 sm:grid-cols-2 lg:grid-cols-3">
            <li className={`relative -rotate-2 self-start p-6 text-xl leading-snug ${s.paper} ${s.pin}`}>{pin}</li>
            <li aria-hidden className={`relative rotate-2 self-start lg:mt-10 ${s.photo} ${s.pin}`}><Image src="/game/scene-p2.webp" alt="" width={560} height={373} unoptimized className="h-auto w-full" /></li>
            <li className={`relative rotate-1 self-start p-6 text-xl leading-snug ${s.paper} ${s.pin}`}>{nights}</li>
            <li aria-hidden className={`relative -rotate-3 self-start ${s.photo} ${s.pin}`}><Image src="/game/scene-p3.webp" alt="" width={560} height={373} unoptimized className="h-auto w-full" /></li>
            <li className={`relative rotate-1 self-start p-6 text-xl leading-snug lg:mt-10 ${s.paper} ${s.pin}`}>{codes}</li>
            <li className={`relative -rotate-1 self-start p-6 text-xl leading-snug ${s.paper} ${s.pin}`}>{c.narrator}</li>
          </ul>
        </div>
      </section>

      <section className={`relative z-10 isolate flex min-h-svh items-end overflow-hidden bg-[#070606] ${s.grain}`}>
        <div aria-hidden className="absolute top-0 right-0 -z-10 h-[28rem] w-full overflow-hidden lg:h-full lg:w-[70%]"><Shot id="garaj" className="origin-[80%_25%] scale-150 object-[60%_50%]" /><div className={`absolute inset-0 ${s.fade}`} /></div>
        <div className="relative z-10 w-full px-6 pt-[21rem] pb-16 lg:w-1/2 lg:px-14 lg:pb-24">
          <p className={`text-[clamp(2.2rem,4.6vw,4.6rem)] leading-[1.02] text-balance ${s.display}`}>{c.captions[5]}</p>
          <p className="mt-6 max-w-lg text-lg leading-relaxed">{c.price}</p>
          <div className="mt-8 flex flex-wrap items-center gap-x-8 gap-y-4"><PlayKelsey {...playProps} className={playButton} /><p>{c.soon}</p></div>
          <p className="mt-10 max-w-lg text-sm text-[#b3aa9a]">{c.content}</p>
        </div>
      </section>

      <footer className="relative z-10 flex flex-wrap items-center gap-x-8 bg-[#070606] px-6 py-6 text-sm lg:px-14">
        <Link href="/privacy/game" className="inline-flex min-h-11 items-center hover:text-white">{c.privacy}</Link>
        <a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex min-h-11 items-center hover:text-white">{CONTACT_EMAIL}</a>
        <Link href="/scanner" className="inline-flex min-h-11 items-center hover:text-white sm:ml-auto">{c.scanner}</Link>
      </footer>
    </div>
  );
}

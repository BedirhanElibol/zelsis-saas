import Image from 'next/image';
import Link from 'next/link';
import { OldHomeHash } from '@/components/game/OldHomeHash';
import { GAME_COPY, GAME_LANGS, gamePath, type GameLang } from '@/data/game-copy';
import { CONTACT_EMAIL } from '@/lib/contact';

const SERIF = { fontFamily: 'Georgia, "Times New Roman", serif' };

/** A phone cut out of the store screenshots. The corner radius matches the frame in the picture. */
function Phone({ lang, n, alt, eager, className = '' }: { lang: GameLang; n: number; alt: string; eager?: boolean; className?: string }) {
  return (
    <Image
      src={`/game/${lang}-${n}.webp`}
      alt={alt}
      width={528}
      height={1080}
      unoptimized
      loading={eager ? 'eager' : 'lazy'}
      fetchPriority={eager ? 'high' : undefined}
      className={`h-auto shadow-2xl shadow-black ${className}`}
      style={{ borderRadius: '8.6% / 4.2%' }}
    />
  );
}

/** Home page of the game, one per language. Static: no data is read or stored. */
export function GameHome({ lang }: { lang: GameLang }) {
  const c = GAME_COPY[lang];
  return (
    <div lang={lang === 'pt' ? 'pt-BR' : lang} className="min-h-full bg-[#0b0806] text-[#d9cdb8]">
      <OldHomeHash />

      <section className="relative isolate overflow-hidden px-6 pt-8 pb-20 lg:pb-28">
        <div aria-hidden className="absolute inset-0 -z-10 bg-cover bg-center opacity-40" style={{ backgroundImage: 'url(/game/wood.webp)' }} />
        <div aria-hidden className="absolute inset-0 -z-10 bg-[radial-gradient(ellipse_at_75%_45%,transparent,#0b0806_72%)]" />
        <div aria-hidden className="absolute inset-x-0 bottom-0 -z-10 h-40 bg-gradient-to-b from-transparent to-[#0b0806]" />

        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-x-8 gap-y-2">
          <span className="text-2xl font-bold text-[#f7ecd7]" style={SERIF}>Zelsis</span>
          <nav aria-label={c.langs} className="flex flex-wrap gap-x-4 text-sm">
            {GAME_LANGS.map((l) => (
              <Link
                key={l}
                href={gamePath(l)}
                lang={l}
                aria-current={l === lang ? 'page' : undefined}
                className={`inline-flex min-h-11 items-center hover:text-white ${l === lang ? 'text-[#f6d27a]' : ''}`}
              >
                {GAME_COPY[l].name}
              </Link>
            ))}
          </nav>
        </div>

        <div className="mx-auto mt-10 grid max-w-6xl items-center gap-14 lg:mt-16 lg:grid-cols-[1.3fr_1fr]">
          <div>
            <h1 className="max-w-xl text-4xl font-bold leading-[1.15] text-balance text-[#f7ecd7] sm:text-5xl" style={SERIF}>{c.headline}</h1>
            <p className="mt-6 max-w-lg text-lg leading-relaxed">{c.intro}</p>
            <p className="mt-8 text-lg font-semibold text-[#f6d27a]">{c.soon}</p>
          </div>
          <Phone lang={lang} n={1} alt={c.captions[0]} eager className="mx-auto w-60 rotate-3 sm:w-72" />
        </div>
      </section>

      <section className="px-6 py-16 lg:py-24">
        <div className="mx-auto max-w-6xl">
          <h2 className="text-3xl font-bold text-[#f7ecd7] sm:text-4xl" style={SERIF}>{c.phones}</h2>
          <ul className="mt-10 grid gap-x-8 gap-y-14 sm:grid-cols-2 lg:grid-cols-4">
            {c.phoneList.map((p, i) => (
              <li key={p.name}>
                <Phone lang={lang} n={i + 1} alt={c.captions[i]} className="w-44 sm:w-full" />
                <h3 className="mt-6 inline-block -rotate-2 rounded-sm bg-[#e4d6b4] px-3 py-1 text-lg font-bold text-[#3b2b1a]" style={SERIF}>{p.name}</h3>
                <p className="mt-3 leading-relaxed">{p.text}</p>
                <p className="mt-2 text-sm text-[#f6d27a]">{i === 0 ? c.free : c.first}</p>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section className="px-6 py-16 lg:py-24">
        <div className="mx-auto grid max-w-6xl items-center gap-14 lg:grid-cols-[1fr_1.3fr]">
          <Phone lang={lang} n={5} alt={c.captions[4]} className="mx-auto w-60 -rotate-2 sm:w-72" />
          <div>
            <h2 className="text-3xl font-bold text-[#f7ecd7] sm:text-4xl" style={SERIF}>{c.board}</h2>
            <p className="mt-6 max-w-xl text-lg leading-relaxed">{c.how}</p>
            <p className="mt-4 max-w-xl text-lg leading-relaxed">{c.narrator}</p>
            <p className="mt-4 max-w-xl text-lg leading-relaxed">{c.price}</p>
            <p className="mt-8 max-w-xl text-sm leading-relaxed text-[#b3a68f]">{c.content}</p>
          </div>
        </div>
      </section>

      <footer className="border-t border-[#2c2118] px-6 py-8 text-sm">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-x-8">
          <Link href="/privacy/game" className="inline-flex min-h-11 items-center hover:text-white">{c.privacy}</Link>
          <a href={`mailto:${CONTACT_EMAIL}`} className="inline-flex min-h-11 items-center hover:text-white">{CONTACT_EMAIL}</a>
          <Link href="/scanner" className="inline-flex min-h-11 items-center hover:text-white sm:ml-auto">{c.scanner}</Link>
        </div>
      </footer>
    </div>
  );
}

import type { Metadata } from 'next';
import { GAME_COPY, GAME_LANGS, gamePath, type GameLang } from '@/data/game-copy';

const HREFLANG: Record<GameLang, string> = { en: 'en', tr: 'tr', de: 'de', es: 'es', fr: 'fr', pt: 'pt-BR' };
const OG_LOCALE: Record<GameLang, string> = { en: 'en_US', tr: 'tr_TR', de: 'de_DE', es: 'es_ES', fr: 'fr_FR', pt: 'pt_BR' };

export function gameMetadata(lang: GameLang): Metadata {
  const { title, headline: description } = GAME_COPY[lang];
  const languages: Record<string, string> = { 'x-default': '/' };
  for (const l of GAME_LANGS) languages[HREFLANG[l]] = gamePath(l);
  return {
    title: { absolute: title },
    description,
    keywords: null,
    alternates: { canonical: gamePath(lang), languages },
    openGraph: { title, description, url: gamePath(lang), siteName: 'Zelsis', locale: OG_LOCALE[lang], type: 'website' },
    twitter: { card: 'summary_large_image', title, description },
  };
}

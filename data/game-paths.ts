export const GAME_LANGS = ['en', 'tr', 'de', 'es', 'fr', 'pt'] as const;
export type GameLang = (typeof GAME_LANGS)[number];

export const gamePath = (lang: GameLang): string => (lang === 'en' ? '/' : `/${lang}`);

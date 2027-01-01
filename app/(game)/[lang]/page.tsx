import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { GameHome } from '@/components/game/GameHome';
import { gameMetadata } from '@/components/game/metadata';
import { GAME_LANGS, type GameLang } from '@/data/game-copy';

// Only the listed languages exist here; every other unknown address stays a 404.
export const dynamicParams = false;

export function generateStaticParams() {
  return GAME_LANGS.filter((lang) => lang !== 'en').map((lang) => ({ lang }));
}

const toLang = (value: string): GameLang => GAME_LANGS.find((l) => l === value && l !== 'en') ?? notFound();

export async function generateMetadata({ params }: { params: Promise<{ lang: string }> }): Promise<Metadata> {
  return gameMetadata(toLang((await params).lang));
}

export default async function GamePage({ params }: { params: Promise<{ lang: string }> }) {
  return <GameHome lang={toLang((await params).lang)} />;
}

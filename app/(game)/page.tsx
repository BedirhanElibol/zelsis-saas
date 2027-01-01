import { GameHome } from '@/components/game/GameHome';
import { gameMetadata } from '@/components/game/metadata';

export const metadata = gameMetadata('en');

export default function Home() {
  return <GameHome lang="en" />;
}

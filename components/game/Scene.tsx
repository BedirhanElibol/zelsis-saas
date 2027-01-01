'use client';

import { useEffect, useRef, useState } from 'react';
import s from './game.module.css';

/** A full-screen scene. Once most of it is on screen, the second picture fades in over the first. */
export function Scene({ flip, children }: { flip: boolean; children: React.ReactNode }) {
  const ref = useRef<HTMLLIElement>(null);
  const [seen, setSeen] = useState(false);
  useEffect(() => {
    if (!ref.current) return;
    const io = new IntersectionObserver(([e]) => setSeen(e.isIntersecting), { threshold: 0.75 });
    io.observe(ref.current);
    return () => io.disconnect();
  }, []);
  return <li ref={ref} className={`${s.scene} ${s.grain} ${seen ? s.seen : ''} ${flip ? s.flip : ''}`}>{children}</li>;
}

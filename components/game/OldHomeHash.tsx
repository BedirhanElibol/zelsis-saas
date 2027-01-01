'use client';

import { useEffect } from 'react';

const OLD_SECTIONS = new Set(['#pricing', '#benchmark', '#features', '#workflow', '#faq']);

/** Links such as zelsis.com/#pricing were shared while the scanner was the home page. A hash never reaches the server. */
export function OldHomeHash() {
  useEffect(() => {
    if (OLD_SECTIONS.has(window.location.hash)) window.location.replace(`/scanner${window.location.hash}`);
  }, []);
  return null;
}

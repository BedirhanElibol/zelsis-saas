'use client';

import { useRef, useState } from 'react';
import { X } from 'lucide-react';
import s from './game.module.css';

type Props = { lang: string; play: string; close: string; title: string; className?: string; children?: React.ReactNode };

/** Opens the free story over the page. The game files load only after the click. */
export function PlayKelsey({ lang, play, close, title, className = '', children }: Props) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        className={className}
        aria-label={children ? play : undefined}
        onClick={() => {
          setOpen(true);
          dialog.current?.showModal();
        }}
      >
        {children ?? play}
      </button>
      {/* Closing removes the frame, which also stops the narrator. Progress stays in the browser. */}
      <dialog ref={dialog} aria-label={title} className={s.dialog} onClose={() => setOpen(false)}>
        <div className="flex h-full flex-col items-center justify-center sm:py-4">
          <button
            type="button"
            onClick={() => dialog.current?.close()}
            className="inline-flex min-h-11 w-full items-center justify-center gap-2 bg-black px-4 text-base text-[#f6efe2] hover:text-white sm:w-auto sm:bg-transparent"
          >
            <X size={18} aria-hidden /> {close}
          </button>
          {open && (
            <iframe
              src={`/play/kelsey/index.html?d=${lang}`}
              title={title}
              allow="autoplay"
              className="min-h-0 w-full flex-1 bg-black sm:aspect-[9/18] sm:w-auto sm:rounded-[2rem] sm:border-8 sm:border-[#15181b]"
            />
          )}
        </div>
      </dialog>
    </>
  );
}

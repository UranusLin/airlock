import { useEffect, useState, type RefObject } from 'react';

/**
 * True once the element has scrolled into view. Without IntersectionObserver,
 * or with reduced motion requested, it stays false and the content is shown
 * in its final state.
 */
export function usePlayOnView(ref: RefObject<Element | null>): boolean {
  const [playing, setPlaying] = useState(false);
  useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    if (typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setPlaying(true);
          io.disconnect();
        }
      },
      { threshold: 0.05 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [ref]);
  return playing;
}

import { getSupabase } from '@/lib/supabase';
import { getAttributionData } from '@/lib/attribution';

/** Same key SiteEvents uses for the visit source, so signups and page views share one vocabulary. */
const VISIT_SOURCE_KEY = 'zelsis:visit-source';
/** Only profiles created this recently count as a signup; older accounts keep an empty first touch instead of a wrong one. */
const NEW_PROFILE_WINDOW_MS = 30 * 60 * 1000;

const clean = (value: string | null | undefined) => (value || '').toLowerCase().replace(/[^a-z0-9.\-_]/g, '').slice(0, 60);

/** utm_source from this browser's saved attribution, else the visit source of this session, else "direct". */
export function currentFirstTouchSource(): string {
  try {
    const utm = clean(getAttributionData()?.utm_source);
    if (utm) return utm;
    const visit = clean(sessionStorage.getItem(VISIT_SOURCE_KEY));
    if (visit) return visit;
  } catch {
    /* storage unavailable: count as direct */
  }
  return 'direct';
}

/**
 * Stores where a brand-new account came from. Does nothing for accounts older than a signup window,
 * and the database keeps the first value, so repeat logins cannot change it. Never throws.
 */
export async function saveFirstTouchSource(userId: string): Promise<void> {
  try {
    const supabase = getSupabase();
    if (!supabase || !userId) return;
    await supabase
      .from('profiles')
      .update({ first_touch_source: currentFirstTouchSource(), first_touch_at: new Date().toISOString() })
      .eq('id', userId)
      .is('first_touch_source', null)
      .gte('created_at', new Date(Date.now() - NEW_PROFILE_WINDOW_MS).toISOString());
  } catch {
    /* analytics only: never block sign-in */
  }
}

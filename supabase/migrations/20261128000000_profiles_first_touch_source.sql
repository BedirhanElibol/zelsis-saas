-- Where a signup came from: the visit source of the first session (utm_source, ?ref=badge, referring site or direct).
-- Additive. RLS is already enabled on profiles; the existing own-row update policy covers these columns.
ALTER TABLE public.profiles
  ADD COLUMN IF NOT EXISTS first_touch_source TEXT,
  ADD COLUMN IF NOT EXISTS first_touch_at TIMESTAMPTZ;

ALTER TABLE public.profiles DROP CONSTRAINT IF EXISTS profiles_first_touch_source_format;
ALTER TABLE public.profiles
  ADD CONSTRAINT profiles_first_touch_source_format
  CHECK (first_touch_source IS NULL OR first_touch_source ~ '^[a-z0-9.\-_]{1,60}$');

-- First touch is write-once: later updates cannot change it.
CREATE OR REPLACE FUNCTION public.keep_first_touch()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
BEGIN
  IF OLD.first_touch_source IS NOT NULL THEN
    NEW.first_touch_source := OLD.first_touch_source;
    NEW.first_touch_at := OLD.first_touch_at;
  END IF;
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS tr_keep_first_touch ON public.profiles;
CREATE TRIGGER tr_keep_first_touch
  BEFORE UPDATE ON public.profiles
  FOR EACH ROW EXECUTE FUNCTION public.keep_first_touch();

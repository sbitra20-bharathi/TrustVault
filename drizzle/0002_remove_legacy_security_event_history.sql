-- Safe idempotent migration: remove obsolete legacy security_event_history table and its triggers.
-- Does NOT modify or delete any records or triggers on public.audit_logs.

DO $$
BEGIN
  IF to_regclass('public.security_event_history') IS NOT NULL THEN
    DROP TRIGGER IF EXISTS trg_security_event_history_no_update_delete ON public.security_event_history;
    DROP TRIGGER IF EXISTS trg_security_event_history_no_truncate ON public.security_event_history;
    DROP TABLE public.security_event_history;
  END IF;
END
$$;

DROP FUNCTION IF EXISTS public.prevent_security_event_mutation();

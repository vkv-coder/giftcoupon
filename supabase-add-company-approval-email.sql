-- Daily audit 2026-11-27: approveCompany() in store.html updates
-- gc_companies directly (a store approving/funding a company it
-- onboarded - a legitimate, already-RLS-scoped action via the
-- store_manages_companies policy, not a bypass) but never sent an
-- email, unlike the sibling gc_stores approval flow
-- (gc_admin_approve_store, see supabase-add-approval-email.sql) which
-- already emails the store owner on approval.
--
-- A trigger (not an RPC, unlike the store flow) is the right fit here
-- since the approving write happens directly from store.html's client
-- code via RLS, not through a dedicated RPC - this fires regardless of
-- which code path flips approved=true, same pattern as derasar-boli's
-- dr_profiles_notify_approval trigger.

create or replace function public.gc_companies_notify_approval()
returns trigger
language plpgsql
security definer
set search_path to 'public'
as $function$
declare
  v_email text;
begin
  if new.approved = true and old.approved = false then
    select u.email::text into v_email
    from auth.users u
    where u.id = new.admin_user_id;

    if v_email is not null then
      perform net.http_post(
        url := 'https://telegram-notify.unigoods2026.workers.dev/',
        headers := '{"Content-Type":"application/json"}'::jsonb,
        body := jsonb_build_object(
          'action','sendEmail','to',v_email,'subject','Your company is now approved on Gift Coupon',
          'html','<p>Good news - <b>'||coalesce(new.company_name,'your company')||'</b> has been approved and funded on Gift Coupon.</p><p>You can log in and start generating coupons.</p>'
        )
      );
    end if;
  end if;
  return new;
end;
$function$;

drop trigger if exists gc_companies_notify_approval_trigger on public.gc_companies;
create trigger gc_companies_notify_approval_trigger
  after update on public.gc_companies
  for each row
  execute function public.gc_companies_notify_approval();

-- 002: redesign. Officials who are not group members, settings, analytics summaries.

-- 1. A login can belong to someone who is not a welfare member (e.g. the super admin).
alter table public.members add column if not exists is_member boolean not null default true;
update public.members m set is_member = false
 where exists (select 1 from public.user_roles r where r.member_id = m.id and r.role = 'superadmin');

create or replace view public.member_balances with (security_invoker = true) as
select m.id, m.reg_no, m.full_name, m.phone, m.aliases, m.status, (m.user_id is not null) as has_login, m.must_change_pin,
       coalesce(x.expected, 0) as expected,
       coalesce(y.paid, 0) as paid,
       coalesce(x.expected, 0) - coalesce(y.paid, 0) as balance,
       coalesce(x.n_due, 0) as n_due,
       coalesce(z.n_paid, 0) as n_paid,
       coalesce((select array_agg(r.role order by r.role) from public.user_roles r where r.member_id = m.id), '{}') as roles,
       m.is_member,
       y.last_paid
from public.members m
left join (select member_id, sum(amount_due) filter (where not waived) as expected,
                  count(*) filter (where not waived and amount_due > 0) as n_due
           from public.obligations group by member_id) x on x.member_id = m.id
left join (select member_id, sum(amount) as paid, max(paid_on) as last_paid from public.payments where not reversed group by member_id) y on y.member_id = m.id
left join (select member_id, count(*) as n_paid from public.member_event_status
           where not waived and amount_due > 0 and paid >= amount_due group by member_id) z on z.member_id = m.id;
grant select on public.member_balances to authenticated;

-- new contributions are owed only by active welfare members
create or replace function public.start_contribution(p_title text, p_beneficiary bigint, p_amount numeric, p_due date, p_waive_beneficiary boolean)
returns bigint language plpgsql security definer set search_path = public as $$
declare v_id bigint; n int;
begin
  if not public.is_official() then raise exception 'Only officials can start a contribution'; end if;
  if length(trim(coalesce(p_title,''))) < 3 then raise exception 'Enter a title'; end if;
  if coalesce(p_amount,0) <= 0 then raise exception 'Enter the amount per member'; end if;
  insert into public.contribution_events(title, beneficiary_id, amount, due_on) values (upper(trim(p_title)), p_beneficiary, p_amount, p_due) returning id into v_id;
  insert into public.obligations(member_id, event_id, amount_due, waived, waiver_reason)
    select m.id, v_id, p_amount, (p_waive_beneficiary and m.id = p_beneficiary), case when p_waive_beneficiary and m.id = p_beneficiary then 'Member being supported' end
    from public.members m where m.status = 'active' and m.is_member;
  get diagnostics n = row_count;
  perform public.write_audit('Contribution started', upper(trim(p_title)) || ': KES ' || p_amount || ' each from ' || n || ' members');
  return v_id;
end $$;

-- officials can mark someone as an official only (not a welfare member) or back
create or replace function public.set_is_member(p_member bigint, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Only an admin can do this'; end if;
  update public.members set is_member = p_on where id = p_member;
  perform public.write_audit(case when p_on then 'Set as welfare member' else 'Set as official only' end, (select full_name from public.members where id = p_member));
end $$;

-- 2. Settings (e.g. the number members pay to)
create table if not exists public.app_settings (key text primary key, value text not null default '');
alter table public.app_settings enable row level security;
drop policy if exists settings_read on public.app_settings;
create policy settings_read on public.app_settings for select to authenticated using (true);
grant select on public.app_settings to authenticated;
insert into public.app_settings(key, value) values ('pay_number', ''), ('pay_name', '') on conflict do nothing;

create or replace function public.set_setting(p_key text, p_value text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Only an admin can change settings'; end if;
  if p_key not in ('pay_number', 'pay_name') then raise exception 'Unknown setting'; end if;
  insert into public.app_settings(key, value) values (p_key, coalesce(trim(p_value), ''))
    on conflict (key) do update set value = excluded.value;
  perform public.write_audit('Setting changed', p_key || ' = ' || coalesce(trim(p_value), ''));
end $$;

-- 3. Analytics
-- anonymous group totals any logged-in member may see (no names, no balances)
create or replace function public.group_totals() returns json
language sql stable security definer set search_path = public as $$
  select json_build_object(
    'members', count(*),
    'fully_paid', count(*) filter (where b.balance <= 0),
    'expected', coalesce(sum(b.expected), 0),
    'collected', coalesce(sum(least(b.paid, b.expected)), 0))
  from (select m.id,
               coalesce((select sum(o.amount_due) from obligations o where o.member_id = m.id and not o.waived), 0) as expected,
               coalesce((select sum(p.amount) from payments p where p.member_id = m.id and not p.reversed), 0) as paid,
               coalesce((select sum(o.amount_due) from obligations o where o.member_id = m.id and not o.waived), 0)
             - coalesce((select sum(p.amount) from payments p where p.member_id = m.id and not p.reversed), 0) as balance
        from members m where m.is_member and m.status = 'active') b
  where auth.uid() is not null
$$;

-- payments per month (officials see all rows through RLS; payments without a date are left out)
create or replace view public.payments_by_month with (security_invoker = true) as
select to_char(date_trunc('month', paid_on), 'YYYY-MM') as month, sum(amount) as total, count(*) as n, count(distinct member_id) as payers
from public.payments where not reversed and paid_on is not null
group by 1;
grant select on public.payments_by_month to authenticated;

revoke execute on function public.set_is_member(bigint, boolean), public.set_setting(text, text), public.group_totals() from public, anon;
grant execute on function public.set_is_member(bigint, boolean), public.set_setting(text, text), public.group_totals() to authenticated;

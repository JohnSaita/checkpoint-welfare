-- Check Point Welfare: database schema
-- Paste this whole file into the Supabase SQL Editor and press Run (once).
-- Members log in with phone number + PIN. PINs are stored only as bcrypt hashes in auth.users.
-- All writes go through the functions below, which check the caller's role and write the audit log.

create extension if not exists pgcrypto with schema extensions;

-- ---------- tables ----------
create table if not exists public.members (
  id bigint generated always as identity primary key,
  reg_no int,
  full_name text not null,
  phone text unique check (phone ~ '^254[17][0-9]{8}$'),
  aliases text[] not null default '{}',
  status text not null default 'active' check (status in ('active','inactive','deceased')),
  joined_on date not null default current_date,
  user_id uuid unique references auth.users(id) on delete set null,
  must_change_pin boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.user_roles (
  member_id bigint not null references public.members(id) on delete cascade,
  role text not null check (role in ('treasurer','secretary','admin','superadmin')),
  primary key (member_id, role)
);

create table if not exists public.contribution_events (
  id bigint generated always as identity primary key,
  title text not null,
  beneficiary_id bigint references public.members(id),
  amount numeric(12,2) not null default 500 check (amount > 0),
  opened_on date default current_date,
  due_on date,
  status text not null default 'open' check (status in ('open','closed')),
  created_at timestamptz not null default now()
);

create table if not exists public.obligations (
  member_id bigint not null references public.members(id) on delete cascade,
  event_id bigint not null references public.contribution_events(id) on delete cascade,
  amount_due numeric(12,2) not null check (amount_due >= 0),
  waived boolean not null default false,
  waiver_reason text,
  primary key (member_id, event_id)
);

create table if not exists public.payments (
  id bigint generated always as identity primary key,
  member_id bigint not null references public.members(id),
  amount numeric(12,2) not null check (amount > 0),
  paid_on date,
  method text not null check (method in ('M-Pesa','Cash','Bank','Paper register')),
  mpesa_code text unique,
  note text,
  recorded_by text,
  recorded_at timestamptz not null default now(),
  reversed boolean not null default false,
  reversed_at timestamptz,
  reversed_by text,
  reversal_reason text
);
create index if not exists payments_member_idx on public.payments(member_id);

create table if not exists public.allocations (
  id bigint generated always as identity primary key,
  payment_id bigint not null references public.payments(id) on delete cascade,
  event_id bigint not null references public.contribution_events(id),
  amount numeric(12,2) not null check (amount > 0)
);
create index if not exists allocations_payment_idx on public.allocations(payment_id);

create table if not exists public.audit_log (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  actor_user uuid default auth.uid(),
  actor_name text,
  action text not null,
  detail text
);

-- ---------- helpers ----------
create or replace function public.my_member_id() returns bigint
language sql stable security definer set search_path = public as $$
  select id from public.members where user_id = auth.uid()
$$;

create or replace function public.has_role(roles text[]) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.user_roles r join public.members m on m.id = r.member_id
                 where m.user_id = auth.uid() and r.role = any(roles))
$$;

create or replace function public.is_official() returns boolean language sql stable as $$
  select public.has_role(array['treasurer','secretary','admin','superadmin']) $$;
create or replace function public.is_admin() returns boolean language sql stable as $$
  select public.has_role(array['admin','superadmin']) $$;
create or replace function public.is_super() returns boolean language sql stable as $$
  select public.has_role(array['superadmin']) $$;

create or replace function public.actor_label() returns text
language sql stable security definer set search_path = public as $$
  select coalesce((select m.full_name || coalesce(' (' || (select string_agg(initcap(r.role), ', ') from public.user_roles r where r.member_id = m.id) || ')', '')
                   from public.members m where m.user_id = auth.uid()), 'System')
$$;

create or replace function public.write_audit(p_action text, p_detail text) returns void
language sql security definer set search_path = public as $$
  insert into public.audit_log(actor_name, action, detail) values (public.actor_label(), p_action, p_detail)
$$;

create or replace function public.norm_phone(p text) returns text language sql immutable as $$
  select case
    when regexp_replace(coalesce(p,''), '\D', '', 'g') ~ '^0[17][0-9]{8}$' then '254' || substr(regexp_replace(p, '\D', '', 'g'), 2)
    when regexp_replace(coalesce(p,''), '\D', '', 'g') ~ '^254[17][0-9]{8}$' then regexp_replace(p, '\D', '', 'g')
    when regexp_replace(coalesce(p,''), '\D', '', 'g') ~ '^[17][0-9]{8}$' then '254' || regexp_replace(p, '\D', '', 'g')
    else null end
$$;

-- the login name used behind the scenes; the app does the same conversion
create or replace function public.login_email(p_phone text) returns text language sql immutable as $$
  select 'p' || p_phone || '@members.checkpointwelfare.local' $$;

-- ---------- row level security: read rules ----------
alter table public.members enable row level security;
alter table public.user_roles enable row level security;
alter table public.contribution_events enable row level security;
alter table public.obligations enable row level security;
alter table public.payments enable row level security;
alter table public.allocations enable row level security;
alter table public.audit_log enable row level security;

drop policy if exists members_read on public.members;
create policy members_read on public.members for select to authenticated
  using (user_id = (select auth.uid()) or (select public.is_official()));
drop policy if exists roles_read on public.user_roles;
create policy roles_read on public.user_roles for select to authenticated
  using (member_id = (select public.my_member_id()) or (select public.is_official()));
drop policy if exists events_read on public.contribution_events;
create policy events_read on public.contribution_events for select to authenticated using (true);
drop policy if exists obligations_read on public.obligations;
create policy obligations_read on public.obligations for select to authenticated
  using (member_id = (select public.my_member_id()) or (select public.is_official()));
drop policy if exists payments_read on public.payments;
create policy payments_read on public.payments for select to authenticated
  using (member_id = (select public.my_member_id()) or (select public.is_official()));
drop policy if exists allocations_read on public.allocations;
create policy allocations_read on public.allocations for select to authenticated
  using (exists (select 1 from public.payments p where p.id = payment_id
                 and (p.member_id = (select public.my_member_id()) or (select public.is_official()))));
drop policy if exists audit_read on public.audit_log;
create policy audit_read on public.audit_log for select to authenticated using ((select public.is_official()));
-- No insert/update/delete policies: tables can only be changed through the functions below.

revoke all on all tables in schema public from anon;
grant select on all tables in schema public to authenticated;

-- ---------- views (respect the rules above) ----------
create or replace view public.member_event_status with (security_invoker = true) as
select o.member_id, e.id as event_id, e.title, e.opened_on, e.due_on, e.status as event_status, e.amount,
       o.amount_due, o.waived,
       coalesce((select sum(a.amount) from public.allocations a join public.payments p on p.id = a.payment_id
                 where a.event_id = e.id and p.member_id = o.member_id and not p.reversed), 0) as paid
from public.obligations o join public.contribution_events e on e.id = o.event_id;

create or replace view public.member_balances with (security_invoker = true) as
select m.id, m.reg_no, m.full_name, m.phone, m.aliases, m.status, (m.user_id is not null) as has_login, m.must_change_pin,
       coalesce(x.expected, 0) as expected,
       coalesce(y.paid, 0) as paid,
       coalesce(x.expected, 0) - coalesce(y.paid, 0) as balance,
       coalesce(x.n_due, 0) as n_due,
       coalesce(z.n_paid, 0) as n_paid,
       coalesce((select array_agg(r.role order by r.role) from public.user_roles r where r.member_id = m.id), '{}') as roles
from public.members m
left join (select member_id, sum(amount_due) filter (where not waived) as expected,
                  count(*) filter (where not waived and amount_due > 0) as n_due
           from public.obligations group by member_id) x on x.member_id = m.id
left join (select member_id, sum(amount) as paid from public.payments where not reversed group by member_id) y on y.member_id = m.id
left join (select member_id, count(*) as n_paid from public.member_event_status
           where not waived and amount_due > 0 and paid >= amount_due group by member_id) z on z.member_id = m.id;

create or replace view public.event_summary with (security_invoker = true) as
select e.id, e.title, e.amount, e.opened_on, e.due_on, e.status,
       coalesce(sum(s.amount_due) filter (where not s.waived), 0) as target,
       coalesce(sum(least(s.paid, s.amount_due)) filter (where not s.waived), 0) as collected,
       count(*) filter (where not s.waived and s.amount_due > 0 and s.paid >= s.amount_due) as n_paid,
       count(*) filter (where not s.waived and s.amount_due > 0) as n_members
from public.contribution_events e left join public.member_event_status s on s.event_id = e.id
group by e.id;

grant select on public.member_event_status, public.member_balances, public.event_summary to authenticated;

-- ---------- logins and PINs ----------
create or replace function public.weak_pin(p_pin text, p_phone text) returns boolean language sql immutable as $$
  select p_pin !~ '^[0-9]{4,6}$'
      or p_pin ~ '^(.)\1+$'
      or position(p_pin in '0123456789') > 0
      or position(p_pin in '9876543210') > 0
      or position(p_pin in coalesce(p_phone,'')) > 0
$$;

-- internal: create or reset the auth user for a member
create or replace function public._set_login(p_member bigint, p_pin text, p_must_change boolean) returns void
language plpgsql security definer set search_path = public, extensions, auth as $$
declare m public.members; v_uid uuid; v_email text;
begin
  select * into m from public.members where id = p_member;
  if m.id is null then raise exception 'Member not found'; end if;
  if m.phone is null then raise exception 'Add a phone number for % first', m.full_name; end if;
  if p_pin !~ '^[0-9]{4,6}$' then raise exception 'A PIN has 4 to 6 digits'; end if;
  v_email := public.login_email(m.phone);
  if m.user_id is null then
    v_uid := gen_random_uuid();
    insert into auth.users (instance_id, id, aud, role, email, encrypted_password, email_confirmed_at,
      raw_app_meta_data, raw_user_meta_data, created_at, updated_at,
      confirmation_token, recovery_token, email_change_token_new, email_change, email_change_token_current, phone_change, phone_change_token, reauthentication_token)
    values ('00000000-0000-0000-0000-000000000000', v_uid, 'authenticated', 'authenticated', v_email,
      crypt('cpw:' || p_pin, gen_salt('bf')), now(),
      '{"provider":"email","providers":["email"]}', jsonb_build_object('member_id', m.id), now(), now(),
      '', '', '', '', '', '', '', '');
    insert into auth.identities (id, user_id, provider_id, provider, identity_data, last_sign_in_at, created_at, updated_at)
    values (gen_random_uuid(), v_uid, v_uid::text, 'email',
      jsonb_build_object('sub', v_uid::text, 'email', v_email, 'email_verified', true), now(), now(), now());
    update public.members set user_id = v_uid, must_change_pin = p_must_change where id = m.id;
  else
    update auth.users set encrypted_password = crypt('cpw:' || p_pin, gen_salt('bf')), email = v_email, updated_at = now()
      where id = m.user_id;
    update auth.identities set identity_data = identity_data || jsonb_build_object('email', v_email), updated_at = now()
      where user_id = m.user_id and provider = 'email';
    update public.members set must_change_pin = p_must_change where id = m.id;
  end if;
end $$;
revoke all on function public._set_login(bigint, text, boolean) from public, anon, authenticated;

-- officials give a member a starting PIN (member must change it at first login)
create or replace function public.issue_pin(p_member bigint, p_pin text) returns void
language plpgsql security definer set search_path = public as $$
declare v_roles text[]; v_name text; v_had boolean;
begin
  if not public.is_official() then raise exception 'Only officials can issue PINs'; end if;
  select coalesce(array_agg(role), '{}') into v_roles from public.user_roles where member_id = p_member;
  if 'superadmin' = any(v_roles) and p_member <> public.my_member_id() then raise exception 'Only the super admin can change the super admin PIN'; end if;
  if 'admin' = any(v_roles) and not public.is_super() then raise exception 'Only the super admin can reset an admin PIN'; end if;
  if (v_roles && array['treasurer','secretary']) and not public.is_admin() then raise exception 'Only an admin can reset an official''s PIN'; end if;
  select full_name, user_id is not null into v_name, v_had from public.members where id = p_member;
  perform public._set_login(p_member, p_pin, true);
  perform public.write_audit(case when v_had then 'PIN reset' else 'Login created' end, v_name || ': starting PIN issued');
end $$;

-- a logged-in member changes their own PIN
create or replace function public.change_my_pin(p_old text, p_new text) returns void
language plpgsql security definer set search_path = public, extensions, auth as $$
declare m public.members; ok boolean;
begin
  select * into m from public.members where user_id = auth.uid();
  if m.id is null then raise exception 'Not logged in'; end if;
  select encrypted_password = crypt('cpw:' || p_old, encrypted_password) into ok from auth.users where id = auth.uid();
  if not ok then raise exception 'Your current PIN is not correct'; end if;
  if public.weak_pin(p_new, m.phone) then raise exception 'Choose 4 to 6 digits that are not all the same, not in order, and not part of your phone number'; end if;
  if p_new = p_old then raise exception 'Choose a PIN different from the starting PIN'; end if;
  update auth.users set encrypted_password = crypt('cpw:' || p_new, gen_salt('bf')), updated_at = now() where id = auth.uid();
  update public.members set must_change_pin = false where id = m.id;
  perform public.write_audit('PIN changed', m.full_name || ' changed their own PIN');
end $$;

-- ---------- members ----------
create or replace function public.save_member(p_id bigint, p_name text, p_phone text, p_aliases text[], p_status text default 'active')
returns bigint language plpgsql security definer set search_path = public as $$
declare v_phone text := public.norm_phone(p_phone); old public.members; v_id bigint;
begin
  if not public.is_official() then raise exception 'Only officials can change members'; end if;
  if length(trim(coalesce(p_name,''))) < 3 then raise exception 'Enter the full name'; end if;
  if p_phone is not null and trim(p_phone) <> '' and v_phone is null then raise exception 'Enter a Kenyan mobile number such as 0712 345 678'; end if;
  if v_phone is not null and exists (select 1 from public.members where phone = v_phone and id is distinct from p_id) then
    raise exception 'Another member already uses this number'; end if;
  if p_id is null then
    insert into public.members(full_name, phone, aliases, status, reg_no)
      values (upper(trim(p_name)), v_phone, coalesce(p_aliases,'{}'), coalesce(p_status,'active'), (select coalesce(max(reg_no),0)+1 from public.members))
      returning id into v_id;
    perform public.write_audit('Member added', upper(trim(p_name)) || coalesce(' (' || v_phone || ')', ''));
  else
    select * into old from public.members where id = p_id;
    if old.id is null then raise exception 'Member not found'; end if;
    if exists (select 1 from public.user_roles where member_id = p_id and role = 'superadmin') and not public.is_super() then
      raise exception 'Only the super admin can change the super admin''s details'; end if;
    update public.members set full_name = upper(trim(p_name)), phone = v_phone, aliases = coalesce(p_aliases,'{}'), status = coalesce(p_status, status) where id = p_id;
    if old.user_id is not null and v_phone is distinct from old.phone then
      if v_phone is null then raise exception 'A member with a login needs a phone number'; end if;
      update auth.users set email = public.login_email(v_phone), updated_at = now() where id = old.user_id;
      update auth.identities set identity_data = identity_data || jsonb_build_object('email', public.login_email(v_phone)) where user_id = old.user_id and provider = 'email';
    end if;
    perform public.write_audit('Member updated', old.full_name ||
      case when v_phone is distinct from old.phone then ': phone ' || coalesce(old.phone,'none') || ' to ' || coalesce(v_phone,'none') else '' end ||
      case when upper(trim(p_name)) <> old.full_name then ': name changed to ' || upper(trim(p_name)) else '' end ||
      case when coalesce(p_status, old.status) <> old.status then ': status ' || old.status || ' to ' || p_status else '' end);
    v_id := p_id;
  end if;
  return v_id;
end $$;

-- ---------- roles ----------
create or replace function public.set_role(p_member bigint, p_role text, p_on boolean) returns void
language plpgsql security definer set search_path = public as $$
declare v_name text;
begin
  if p_role not in ('treasurer','secretary','admin') then raise exception 'Unknown role'; end if;
  if p_role = 'admin' and not public.is_super() then raise exception 'Only the super admin can add or remove admins'; end if;
  if p_role in ('treasurer','secretary') and not public.is_admin() then raise exception 'Only an admin can change officials'; end if;
  select full_name into v_name from public.members where id = p_member;
  if v_name is null then raise exception 'Member not found'; end if;
  if p_on then
    insert into public.user_roles(member_id, role) values (p_member, p_role) on conflict do nothing;
  else
    delete from public.user_roles where member_id = p_member and role = p_role;
  end if;
  perform public.write_audit(case when p_on then 'Role given' else 'Role removed' end, v_name || ': ' || initcap(p_role));
end $$;

-- ---------- contributions ----------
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
    from public.members m where m.status = 'active';
  get diagnostics n = row_count;
  perform public.write_audit('Contribution started', upper(trim(p_title)) || ': KES ' || p_amount || ' each from ' || n || ' members');
  return v_id;
end $$;

create or replace function public.set_contribution_status(p_event bigint, p_status text) returns void
language plpgsql security definer set search_path = public as $$
declare v_title text;
begin
  if not public.is_official() then raise exception 'Only officials can do this'; end if;
  update public.contribution_events set status = p_status where id = p_event returning title into v_title;
  perform public.write_audit(case when p_status = 'closed' then 'Contribution closed' else 'Contribution reopened' end, v_title);
end $$;

create or replace function public.set_waiver(p_member bigint, p_event bigint, p_waived boolean, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not public.is_official() then raise exception 'Only officials can do this'; end if;
  update public.obligations set waived = p_waived, waiver_reason = case when p_waived then p_reason end where member_id = p_member and event_id = p_event;
  perform public.write_audit(case when p_waived then 'Contribution waived' else 'Waiver removed' end,
    (select full_name from public.members where id = p_member) || ': ' || (select title from public.contribution_events where id = p_event) || coalesce('. Reason: ' || p_reason, ''));
end $$;

-- ---------- payments ----------
create or replace function public.record_payment(p_member bigint, p_amount numeric, p_paid_on date, p_method text, p_code text, p_event bigint default null, p_note text default null)
returns bigint language plpgsql security definer set search_path = public as $$
declare v_id bigint; v_code text := nullif(upper(trim(coalesce(p_code,''))), ''); v_left numeric := p_amount; r record; a numeric; v_name text; v_dup record; v_alloc text := '';
begin
  if not public.is_official() then raise exception 'Only officials can record payments'; end if;
  select full_name into v_name from public.members where id = p_member;
  if v_name is null then raise exception 'Member not found'; end if;
  if coalesce(p_amount,0) <= 0 then raise exception 'Enter an amount above zero'; end if;
  if p_paid_on is null or p_paid_on > current_date + 1 then raise exception 'Enter a date that is not in the future'; end if;
  if p_method not in ('M-Pesa','Cash','Bank') then raise exception 'Choose M-Pesa, Cash or Bank'; end if;
  if p_method = 'M-Pesa' and (v_code is null or v_code !~ '^[A-Z0-9]{10}$') then raise exception 'An M-Pesa code has 10 letters and numbers'; end if;
  if v_code is not null then
    select p.paid_on, m.full_name into v_dup from public.payments p join public.members m on m.id = p.member_id where p.mpesa_code = v_code;
    if found then raise exception 'This code was already recorded for % on %', v_dup.full_name, to_char(v_dup.paid_on, 'DD Mon YYYY'); end if;
  end if;
  insert into public.payments(member_id, amount, paid_on, method, mpesa_code, note, recorded_by)
    values (p_member, p_amount, p_paid_on, p_method, v_code, p_note, public.actor_label()) returning id into v_id;
  for r in select s.event_id, s.title, greatest(s.amount_due - s.paid, 0) as need
           from public.member_event_status s
           where s.member_id = p_member and not s.waived and (p_event is null or s.event_id = p_event)
           order by s.opened_on nulls first, s.event_id loop
    exit when v_left <= 0;
    a := case when p_event is not null then v_left else least(r.need, v_left) end;
    if a > 0 then
      insert into public.allocations(payment_id, event_id, amount) values (v_id, r.event_id, a);
      v_left := v_left - a; v_alloc := v_alloc || case when v_alloc = '' then '' else ', ' end || r.title;
    end if;
  end loop;
  perform public.write_audit('Payment recorded', v_name || ': KES ' || p_amount || ' by ' || p_method || coalesce(' ' || v_code, '') ||
    case when v_alloc = '' then ' as credit' else ' towards ' || v_alloc end || case when v_left > 0 and v_alloc <> '' then ', KES ' || v_left || ' as credit' else '' end);
  return v_id;
end $$;

create or replace function public.reverse_payment(p_payment bigint, p_reason text) returns void
language plpgsql security definer set search_path = public as $$
declare p record;
begin
  if not public.is_official() then raise exception 'Only officials can reverse payments'; end if;
  if length(trim(coalesce(p_reason,''))) < 5 then raise exception 'Give a short reason'; end if;
  select py.*, m.full_name into p from public.payments py join public.members m on m.id = py.member_id where py.id = p_payment;
  if p.id is null then raise exception 'Payment not found'; end if;
  if p.reversed then raise exception 'Already reversed'; end if;
  update public.payments set reversed = true, reversed_at = now(), reversed_by = public.actor_label(), reversal_reason = trim(p_reason) where id = p_payment;
  perform public.write_audit('Payment reversed', p.full_name || ': KES ' || p.amount || coalesce(' ' || p.mpesa_code, '') || '. Reason: ' || trim(p_reason));
end $$;

create or replace function public.log_event(p_action text, p_detail text) returns void
language plpgsql security definer set search_path = public as $$
begin
  if p_action not in ('Log in','Reminder') then raise exception 'Not allowed'; end if;
  if p_action = 'Reminder' and not public.is_official() then raise exception 'Not allowed'; end if;
  perform public.write_audit(p_action, left(p_detail, 300));
end $$;

-- ---------- super admin bootstrap (run by the project owner in the SQL Editor only) ----------
create or replace function public.bootstrap_superadmin(p_member bigint, p_phone text, p_pin text) returns void
language plpgsql security definer set search_path = public as $$
begin
  update public.members set phone = public.norm_phone(p_phone) where id = p_member;
  if not found then raise exception 'Member not found'; end if;
  perform public._set_login(p_member, p_pin, true);
  insert into public.user_roles(member_id, role) values (p_member, 'superadmin') on conflict do nothing;
  insert into public.audit_log(actor_name, action, detail) values ('System', 'Super admin set', (select full_name from public.members where id = p_member));
end $$;

-- ---------- function permissions ----------
revoke execute on all functions in schema public from public, anon;
grant execute on function public.my_member_id(), public.has_role(text[]), public.is_official(), public.is_admin(), public.is_super(),
  public.issue_pin(bigint, text), public.change_my_pin(text, text), public.save_member(bigint, text, text, text[], text),
  public.set_role(bigint, text, boolean), public.start_contribution(text, bigint, numeric, date, boolean),
  public.set_contribution_status(bigint, text), public.set_waiver(bigint, bigint, boolean, text),
  public.record_payment(bigint, numeric, date, text, text, bigint, text), public.reverse_payment(bigint, text),
  public.log_event(text, text), public.norm_phone(text), public.login_email(text), public.weak_pin(text, text), public.actor_label()
  to authenticated;
revoke execute on function public.bootstrap_superadmin(bigint, text, text), public._set_login(bigint, text, boolean), public.write_audit(text, text) from authenticated;

-- keeps the free project awake: a daily GitHub Action calls this (it reveals nothing)
create or replace function public.ping() returns int language sql stable as $$ select 1 $$;
grant execute on function public.ping() to anon, authenticated;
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

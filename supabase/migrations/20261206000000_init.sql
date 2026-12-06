-- Veyl schema. The engine writes with the service role (bypasses RLS) and filters by
-- tenant in every query. RLS is defense in depth for any direct client reads.

create extension if not exists pgcrypto;

create table public.tenants (
  id          text primary key default ('tnt_' || encode(gen_random_bytes(10), 'hex')),
  name        text not null check (length(name) between 1 and 120),
  created_at  timestamptz not null default now()
);

create table public.memberships (
  tenant_id   text not null references public.tenants(id) on delete cascade,
  user_id     uuid not null references auth.users(id) on delete cascade,
  role        text not null default 'member' check (role in ('owner', 'admin', 'member', 'viewer')),
  created_at  timestamptz not null default now(),
  primary key (tenant_id, user_id)
);
create index memberships_user_idx on public.memberships(user_id);

-- Provider credentials. secret_sealed is AES-256-GCM ciphertext bound to the row id;
-- the key never reaches the database. No client role can read this table at all.
create table public.connections (
  id             text primary key,
  tenant_id      text not null references public.tenants(id) on delete cascade,
  provider       text not null default 'vercel' check (provider = 'vercel'),
  access         text not null check (access in ('read', 'write')),
  method         text not null check (method in ('oauth', 'token')),
  team_id        text not null default '',
  secret_sealed  text not null,
  label          text not null default '',
  created_at     timestamptz not null default now()
);
create index connections_tenant_idx on public.connections(tenant_id);

create table public.projects (
  id                   text primary key,
  tenant_id            text not null references public.tenants(id) on delete cascade,
  read_connection_id   text not null references public.connections(id) on delete restrict,
  write_connection_id  text references public.connections(id) on delete set null,
  provider_project_id  text not null,
  name                 text not null default '',
  plan                 text not null default 'pro',
  mode                 text not null default 'shadow' check (mode in ('shadow', 'approval', 'enforce')),
  sensors_installed    boolean not null default false,
  allowlist            text[] not null default '{}',
  created_at           timestamptz not null default now(),
  unique (tenant_id, provider_project_id)
);
-- The engine upserts "" for read-only projects; normalize it to NULL.
create or replace function public.veyl_normalize_project() returns trigger language plpgsql as $$
begin
  if new.write_connection_id = '' then new.write_connection_id := null; end if;
  return new;
end $$;
create trigger projects_normalize before insert or update on public.projects
  for each row execute function public.veyl_normalize_project();

create table public.incidents (
  id          text primary key,
  tenant_id   text not null references public.tenants(id) on delete cascade,
  project_id  text not null references public.projects(id) on delete cascade,
  confidence  text not null,
  delta       text not null,
  status      text not null,
  label       text not null default '',
  first_seen  timestamptz not null,
  last_seen   timestamptz not null,
  doc         jsonb not null,
  pseudonymized boolean not null default false
);
create index incidents_tenant_seen_idx on public.incidents(tenant_id, last_seen desc);

create table public.mitigations (
  id          text primary key,
  tenant_id   text not null references public.tenants(id) on delete cascade,
  project_id  text not null references public.projects(id) on delete cascade,
  status      text not null,
  expires_at  timestamptz not null,
  doc         jsonb not null
);
create index mitigations_live_idx on public.mitigations(status) where status in ('proposed', 'approved', 'applied');

-- Append-only, hash-chained audit log.
create table public.audit_log (
  id          bigserial primary key,
  seq         bigint not null,
  at          timestamptz not null,
  tenant_id   text not null references public.tenants(id) on delete cascade,
  project_id  text,
  actor       text not null,
  action      text not null,
  detail      jsonb,
  prev_hash   text not null,
  hash        text not null unique
);
create index audit_tenant_idx on public.audit_log(tenant_id, at desc);

create or replace function public.veyl_audit_immutable() returns trigger language plpgsql as $$
begin
  -- Deletion is allowed only through tenant erasure (cascade) by the service role.
  if tg_op = 'UPDATE' then raise exception 'audit_log is append-only'; end if;
  if tg_op = 'DELETE' and current_setting('role', true) not in ('service_role', 'postgres') then
    raise exception 'audit_log is append-only';
  end if;
  return old;
end $$;
create trigger audit_no_update before update or delete on public.audit_log
  for each row execute function public.veyl_audit_immutable();

-- Server-only settings (pseudonymization key). Never exposed to clients.
create table public.veyl_settings (
  key    text primary key,
  value  text not null
);
insert into public.veyl_settings(key, value) values ('pseudonym_key', encode(gen_random_bytes(32), 'hex'))
on conflict do nothing;

-- ------------------------------------------------------------------ RLS
alter table public.tenants       enable row level security;
alter table public.memberships   enable row level security;
alter table public.connections   enable row level security;
alter table public.projects      enable row level security;
alter table public.incidents     enable row level security;
alter table public.mitigations   enable row level security;
alter table public.audit_log     enable row level security;
alter table public.veyl_settings enable row level security;

create or replace function public.veyl_is_member(t text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.memberships m where m.tenant_id = t and m.user_id = auth.uid());
$$;

create policy tenants_read      on public.tenants     for select to authenticated using (public.veyl_is_member(id));
create policy memberships_read  on public.memberships for select to authenticated using (user_id = auth.uid());
create policy projects_read     on public.projects    for select to authenticated using (public.veyl_is_member(tenant_id));
create policy incidents_read    on public.incidents   for select to authenticated using (public.veyl_is_member(tenant_id));
create policy mitigations_read  on public.mitigations for select to authenticated using (public.veyl_is_member(tenant_id));
create policy audit_read        on public.audit_log   for select to authenticated using (public.veyl_is_member(tenant_id));
-- connections and veyl_settings: no policies => no client access. Writes everywhere go through the engine.

revoke all on public.connections, public.veyl_settings from anon, authenticated;
revoke insert, update, delete on public.tenants, public.memberships, public.projects, public.incidents, public.mitigations, public.audit_log from anon, authenticated;

-- ------------------------------------------------------------------ retention
-- Deletes incidents after 30 days and pseudonymizes source IPs in closed incidents after
-- 7 days (HMAC-SHA256 with a server-only key). Called hourly by the engine (rpc).
create or replace function public.veyl_apply_retention() returns void
language plpgsql security definer set search_path = public as $$
declare k text;
begin
  select value into k from public.veyl_settings where key = 'pseudonym_key';
  delete from public.incidents where last_seen < now() - interval '30 days';
  update public.incidents
     set doc = jsonb_set(doc, '{source}', to_jsonb('pseudo:' || left(encode(hmac(doc->>'source', k, 'sha256'), 'hex'), 16))),
         pseudonymized = true
   where not pseudonymized and status = 'closed' and last_seen < now() - interval '7 days';
  delete from public.mitigations where status not in ('proposed', 'approved', 'applied') and expires_at < now() - interval '30 days';
end $$;
revoke execute on function public.veyl_apply_retention() from anon, authenticated;

-- New users get a personal tenant.
create or replace function public.veyl_on_signup() returns trigger
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  insert into public.tenants(name) values (coalesce(new.email, 'Personal')) returning id into t;
  insert into public.memberships(tenant_id, user_id, role) values (t, new.id, 'owner');
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.veyl_on_signup();

-- 織界者 WorldWeaver 2.7.0 推廣擴散包（可重複執行，冪等）
-- 內容：作品分享公開預覽 RPC、邀請好友獎勵、閱讀量紀錄、新手任務獎勵。
-- 在 Supabase SQL Editor 執行一次即可。分享預覽頁 share.html 需另放 GitHub Pages。

-- ============ 1) 閱讀量紀錄 ============
create table if not exists public.work_views (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  novel_id text not null check (char_length(novel_id) between 1 and 100),
  viewer_id uuid not null references auth.users(id) on delete cascade,
  view_date date not null default current_date,
  created_at timestamptz not null default now(),
  unique (owner_id, novel_id, viewer_id, view_date),
  check (owner_id <> viewer_id)
);
alter table public.work_views enable row level security;
grant select on public.work_views to authenticated;
grant select, insert, update, delete on public.work_views to service_role;
drop policy if exists "work_views owner read" on public.work_views;
create policy "work_views owner read" on public.work_views
  for select using (owner_id = auth.uid());
create index if not exists work_views_owner_idx
  on public.work_views (owner_id, novel_id, created_at desc);

create or replace function public.ww_record_work_view(p_owner uuid, p_novel text)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or p_owner is null or p_owner = auth.uid() then return false; end if;
  if not exists (select 1 from public.novel_showcase
                 where owner_id = p_owner and novel_id = p_novel) then return false; end if;
  insert into public.work_views (owner_id, novel_id, viewer_id)
  values (p_owner, p_novel, auth.uid())
  on conflict (owner_id, novel_id, viewer_id, view_date) do nothing;
  return true;
end $$;
revoke all on function public.ww_record_work_view(uuid, text) from public, anon;
grant execute on function public.ww_record_work_view(uuid, text) to authenticated;

-- ============ 2) 公開分享預覽（anon 可呼叫，只回公開作品） ============
-- 限制級作品只回遮罩資訊（書名/作者/分級），不回簡介、封面與章節內容。
-- 僅好友與不公開作品一律回 null，不會被公開分享。
create or replace function public.ww_public_preview(p_owner uuid, p_novel text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  row public.novel_showcase;
  author_name text;
  chapters jsonb;
begin
  select * into row from public.novel_showcase
   where owner_id = p_owner and novel_id = p_novel and visibility = 'public';
  if not found then return null; end if;
  select nickname into author_name from public.profiles where user_id = p_owner;
  if coalesce(row.is_restricted, false)
     or coalesce(row.data->>'rating','') = 'restricted' then
    return jsonb_build_object(
      'title', row.title, 'author', coalesce(author_name,'織界者'),
      'restricted', true, 'summary', '', 'cover', '', 'chapters', '[]'::jsonb,
      'chapter_count', jsonb_array_length(coalesce(row.data->'chapters','[]'::jsonb)));
  end if;
  select coalesce(jsonb_agg(jsonb_build_object(
           'title', c->>'title',
           'body', left(coalesce(c->>'body',''), 6000)) order by ord), '[]'::jsonb)
    into chapters
    from jsonb_array_elements(coalesce(row.data->'chapters','[]'::jsonb))
         with ordinality as t(c, ord)
   where ord <= 3;
  return jsonb_build_object(
    'title', row.title, 'author', coalesce(author_name,'織界者'),
    'restricted', false, 'summary', coalesce(row.summary,''),
    'cover', coalesce(row.data->>'cover',''),
    'chapters', chapters,
    'chapter_count', jsonb_array_length(coalesce(row.data->'chapters','[]'::jsonb)),
    'updated_at', row.updated_at);
end $$;
revoke all on function public.ww_public_preview(uuid, text) from public;
grant execute on function public.ww_public_preview(uuid, text) to anon, authenticated;

-- ============ 3) 邀請好友獎勵 ============
create table if not exists public.invite_redemptions (
  invitee_id uuid primary key references auth.users(id) on delete cascade,
  inviter_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  check (invitee_id <> inviter_id)
);
alter table public.invite_redemptions enable row level security;
grant select on public.invite_redemptions to authenticated;
grant select, insert, update, delete on public.invite_redemptions to service_role;
drop policy if exists "invite own read" on public.invite_redemptions;
create policy "invite own read" on public.invite_redemptions
  for select using (inviter_id = auth.uid() or invitee_id = auth.uid());
create index if not exists invite_inviter_idx
  on public.invite_redemptions (inviter_id, created_at desc);

create or replace function public.ww_redeem_invite(p_code text)
returns table (granted boolean, stars_gained integer, message text)
language plpgsql security definer set search_path = public as $$
declare
  code text := upper(regexp_replace(coalesce(p_code,''), '^WW-', '', 'i'));
  inviter uuid;
  joined timestamptz;
begin
  if auth.uid() is null then
    return query select false, 0, '請先登入'; return;
  end if;
  select user_id into inviter from public.profiles
   where upper(uid_code) = code limit 1;
  if inviter is null then
    return query select false, 0, '找不到這個邀請碼，請確認有沒有打錯'; return;
  end if;
  if inviter = auth.uid() then
    return query select false, 0, '不能填自己的邀請碼'; return;
  end if;
  if exists (select 1 from public.invite_redemptions where invitee_id = auth.uid()) then
    return query select false, 0, '你已經領過邀請獎勵了'; return;
  end if;
  select created_at into joined from auth.users where id = auth.uid();
  if joined is not null and joined < now() - interval '30 days' then
    return query select false, 0, '邀請獎勵限註冊後 30 天內領取'; return;
  end if;
  insert into public.invite_redemptions (invitee_id, inviter_id)
  values (auth.uid(), inviter);
  perform public.fun_ensure_progress(auth.uid());
  perform public.fun_ensure_progress(inviter);
  perform public.fun_grant(auth.uid(), 20, 20);
  perform public.fun_grant(inviter, 20, 20);
  return query select true, 20, '邀請獎勵已入帳';
end $$;
revoke all on function public.ww_redeem_invite(text) from public, anon;
grant execute on function public.ww_redeem_invite(text) to authenticated;

-- ============ 4) 新手任務獎勵（每任務每人只領一次） ============
create table if not exists public.task_claims (
  user_id uuid not null references auth.users(id) on delete cascade,
  task_key text not null check (char_length(task_key) between 1 and 40),
  stars integer not null default 0,
  created_at timestamptz not null default now(),
  primary key (user_id, task_key)
);
alter table public.task_claims enable row level security;
grant select on public.task_claims to authenticated;
grant select, insert, update, delete on public.task_claims to service_role;
drop policy if exists "task_claims own read" on public.task_claims;
create policy "task_claims own read" on public.task_claims
  for select using (user_id = auth.uid());

create or replace function public.ww_claim_task(p_task text)
returns table (granted boolean, stars_gained integer)
language plpgsql security definer set search_path = public as $$
declare
  reward integer;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  select c.stars into reward from (values
    ('novel',5),('chapter',5),('cover',5),('character',5),('showcase',10),
    ('post',5),('friend',10),('tutorial',5),('sample',5)
  ) as c(task, stars) where c.task = p_task;
  if reward is null then
    return query select false, 0; return;
  end if;
  insert into public.task_claims (user_id, task_key, stars)
  values (auth.uid(), p_task, reward)
  on conflict (user_id, task_key) do nothing;
  if not found then
    return query select false, 0; return;
  end if;
  perform public.fun_ensure_progress(auth.uid());
  perform public.fun_grant(auth.uid(), reward, reward);
  return query select true, reward;
end $$;
revoke all on function public.ww_claim_task(text) from public, anon;
grant execute on function public.ww_claim_task(text) to authenticated;

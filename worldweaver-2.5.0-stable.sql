-- 織界者 2.5.0 穩健先行包後端（在 Supabase SQL Editor 執行一次，可重複執行）
-- 內容：資料備份（作者一鍵完整備份 RPC＋備份紀錄）、推播送達紀錄表、
--       錯誤回報表（去重上報 RPC）、垃圾貼文頻率限制 trigger。
-- 前置：supabase-author-mentions.sql 已執行（is_app_author / profiles.is_author）。
-- 不含任何金鑰；推播紀錄由新版 send-push Edge Function 以 service_role 寫入。

-- ============ 1) 備份紀錄 ============
create table if not exists public.backup_logs (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  kind text not null default 'manual',
  note text not null default '',
  created_at timestamptz not null default now()
);
alter table public.backup_logs enable row level security;
grant select, insert on public.backup_logs to authenticated;
drop policy if exists "backup_logs author read" on public.backup_logs;
create policy "backup_logs author read" on public.backup_logs
  for select using (public.is_app_author(auth.uid()));
drop policy if exists "backup_logs author insert" on public.backup_logs;
create policy "backup_logs author insert" on public.backup_logs
  for insert with check (public.is_app_author(auth.uid()) and user_id = auth.uid());

create or replace function public.ww_record_backup(p_kind text default 'manual', p_note text default '')
returns uuid language plpgsql security definer set search_path = public as $$
declare v_id uuid;
begin
  if not public.is_app_author(auth.uid()) then
    raise exception 'only author can record backup';
  end if;
  insert into public.backup_logs(user_id, kind, note)
  values (auth.uid(), left(coalesce(p_kind,'manual'),40), left(coalesce(p_note,''),200))
  returning id into v_id;
  return v_id;
end $$;
revoke all on function public.ww_record_backup(text,text) from public, anon;
grant execute on function public.ww_record_backup(text,text) to authenticated;

-- 單表轉 JSON 陣列（表不存在或讀不到回 null，不讓整份備份失敗）
create or replace function public.ww_table_json(p_table text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v jsonb;
begin
  if to_regclass('public.' || p_table) is null then return null; end if;
  execute format('select coalesce(jsonb_agg(to_jsonb(t)), ''[]''::jsonb) from public.%I t', p_table)
    into v;
  return v;
exception when others then
  return null;
end $$;
revoke all on function public.ww_table_json(text) from public, anon, authenticated;

-- 作者一鍵完整備份：回傳關鍵表 JSON。
-- 永遠不含：auth 密碼、出生年月日（profiles 剔除 birth_date）、push_tokens、金鑰/secret。
create or replace function public.ww_admin_backup()
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_tables jsonb := '{}'::jsonb;
  v_missing text[] := '{}';
  v_name text;
  v_data jsonb;
  v_names text[] := array[
    'app_config','user_data','shared_novels','novel_collaborators','novel_showcase',
    'community_posts','community_comments','community_likes','community_reports',
    'friendships','notifications','announcements','feedback','circles','circle_members',
    'user_follows','novel_subscriptions','novel_favorites','chapter_comments',
    'writing_contests','contest_entries','contest_votes','user_progress','star_gifts',
    'story_relays','relay_entries','vote_polls','vote_ballots','sprint_rooms',
    'sprint_members','fun_checkins','fun_daily_awards','fun_season_claims',
    'user_blocks','user_keyword_filters','notification_prefs','user_devices',
    'app_banned_users','backup_logs','push_logs','client_errors'];
begin
  if not public.is_app_author(auth.uid()) then
    raise exception 'only author can download full backup';
  end if;
  -- profiles 特別處理：剔除出生年月日
  begin
    select coalesce(jsonb_agg(to_jsonb(p) - 'birth_date'), '[]'::jsonb)
      into v_data from public.profiles p;
    v_tables := v_tables || jsonb_build_object('profiles', v_data);
  exception when others then
    v_missing := array_append(v_missing, 'profiles');
  end;
  foreach v_name in array v_names loop
    v_data := public.ww_table_json(v_name);
    if v_data is null then
      v_missing := array_append(v_missing, v_name);
    else
      v_tables := v_tables || jsonb_build_object(v_name, v_data);
    end if;
  end loop;
  return jsonb_build_object(
    'tables', v_tables,
    'missing_tables', to_jsonb(v_missing),
    'not_included', jsonb_build_array(
      'auth 帳號密碼（永遠不進備份檔）',
      '出生年月日（永遠不進備份檔）',
      'push_tokens 推播 token（永遠不進備份檔）',
      '金鑰與 secret（永遠不進備份檔）'));
end $$;
revoke all on function public.ww_admin_backup() from public, anon;
grant execute on function public.ww_admin_backup() to authenticated;

-- ============ 2) 推播送達紀錄 ============
create table if not exists public.push_logs (
  id uuid primary key default gen_random_uuid(),
  kind text not null default 'user',          -- topic / user / test
  target_user_id uuid,
  title text not null default '',
  ok boolean not null default false,
  sent int not null default 0,
  failed int not null default 0,
  detail text not null default '',
  created_at timestamptz not null default now()
);
alter table public.push_logs enable row level security;
grant select on public.push_logs to authenticated;
drop policy if exists "push_logs author read" on public.push_logs;
create policy "push_logs author read" on public.push_logs
  for select using (public.is_app_author(auth.uid()));
-- 寫入只走 service_role（Edge Function），一般用戶無 insert 權限。

-- ============ 3) 錯誤回報（去重、限量）============
create table if not exists public.client_errors (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  fingerprint text not null,
  app_version text not null default '',
  page text not null default '',
  message text not null default '',
  stack text not null default '',
  platform text not null default '',
  count int not null default 1,
  first_seen timestamptz not null default now(),
  last_seen timestamptz not null default now(),
  unique (user_id, fingerprint, app_version)
);
alter table public.client_errors enable row level security;
grant select, insert, update on public.client_errors to authenticated;
drop policy if exists "client_errors author read" on public.client_errors;
create policy "client_errors author read" on public.client_errors
  for select using (public.is_app_author(auth.uid()));
drop policy if exists "client_errors own insert" on public.client_errors;
create policy "client_errors own insert" on public.client_errors
  for insert with check (user_id = auth.uid());
drop policy if exists "client_errors own update" on public.client_errors;
create policy "client_errors own update" on public.client_errors
  for update using (user_id = auth.uid()) with check (user_id = auth.uid());

create or replace function public.ww_report_client_error(
  p_fingerprint text, p_app_version text, p_page text, p_message text,
  p_stack text default '', p_platform text default '', p_count int default 1)
returns boolean language plpgsql security definer set search_path = public as $$
declare v_recent int;
begin
  if auth.uid() is null then return false; end if;
  -- 限量：每人每小時最多新增 50 筆不同錯誤，超過直接略過（不報錯打擾用戶）
  select count(*) into v_recent from public.client_errors
   where user_id = auth.uid() and first_seen > now() - interval '1 hour';
  if v_recent >= 50 and not exists (
       select 1 from public.client_errors
        where user_id = auth.uid() and fingerprint = left(p_fingerprint,64)
          and app_version = left(coalesce(p_app_version,''),20)) then
    return false;
  end if;
  insert into public.client_errors(user_id, fingerprint, app_version, page, message, stack, platform, count)
  values (auth.uid(), left(p_fingerprint,64), left(coalesce(p_app_version,''),20),
          left(coalesce(p_page,''),40), left(coalesce(p_message,''),600),
          left(coalesce(p_stack,''),500), left(coalesce(p_platform,''),20),
          greatest(1, least(coalesce(p_count,1), 1000)))
  on conflict (user_id, fingerprint, app_version) do update
    set count = public.client_errors.count + excluded.count,
        last_seen = now(), page = excluded.page,
        message = excluded.message, stack = excluded.stack;
  return true;
end $$;
revoke all on function public.ww_report_client_error(text,text,text,text,text,text,int) from public, anon;
grant execute on function public.ww_report_client_error(text,text,text,text,text,text,int) to authenticated;

-- ============ 4) 垃圾貼文頻率限制 ============
-- 一般用戶：貼文 10 分鐘最多 5 篇；留言（含章節留言）5 分鐘最多 10 則。
-- 新帳號（註冊未滿 1 小時）：貼文 10 分鐘最多 1 篇；留言 2 分鐘最多 3 則。
-- 作者不受限。超限 raise 'WW_RATE_LIMIT:<post|comment>:<還要等幾秒>'，前端翻譯成中文。
create or replace function public.ww_spam_guard()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  v_kind text;
  v_fresh boolean;
  v_window interval;
  v_limit int;
  v_count int;
  v_oldest timestamptz;
  v_wait int;
begin
  if public.is_app_author(new.user_id) then return new; end if;
  v_kind := case when tg_table_name = 'community_posts' then 'post' else 'comment' end;
  select (created_at > now() - interval '1 hour') into v_fresh
    from auth.users where id = new.user_id;
  v_fresh := coalesce(v_fresh, false);
  if v_kind = 'post' then
    v_window := interval '10 minutes';
    v_limit := case when v_fresh then 1 else 5 end;
    select count(*), min(created_at) into v_count, v_oldest
      from public.community_posts
     where user_id = new.user_id and created_at > now() - v_window;
  else
    v_window := case when v_fresh then interval '2 minutes' else interval '5 minutes' end;
    v_limit := case when v_fresh then 3 else 10 end;
    select count(*), min(created_at) into v_count, v_oldest from (
      select created_at from public.community_comments
       where user_id = new.user_id and created_at > now() - v_window
      union all
      select created_at from public.chapter_comments
       where user_id = new.user_id and created_at > now() - v_window
    ) s;
  end if;
  if v_count >= v_limit then
    v_wait := greatest(1, ceil(extract(epoch from (v_oldest + v_window - now())))::int);
    raise exception 'WW_RATE_LIMIT:%:%', v_kind, v_wait using errcode = 'P0001';
  end if;
  return new;
end $$;
revoke all on function public.ww_spam_guard() from public, anon, authenticated;

do $$ begin
  if to_regclass('public.community_posts') is not null then
    drop trigger if exists ww_spam_guard_posts on public.community_posts;
    create trigger ww_spam_guard_posts before insert on public.community_posts
      for each row execute function public.ww_spam_guard();
  end if;
  if to_regclass('public.community_comments') is not null then
    drop trigger if exists ww_spam_guard_comments on public.community_comments;
    create trigger ww_spam_guard_comments before insert on public.community_comments
      for each row execute function public.ww_spam_guard();
  end if;
  if to_regclass('public.chapter_comments') is not null then
    drop trigger if exists ww_spam_guard_chapter_comments on public.chapter_comments;
    create trigger ww_spam_guard_chapter_comments before insert on public.chapter_comments
      for each row execute function public.ww_spam_guard();
  end if;
end $$;

-- 完成。之後部署新版 send-push Edge Function，推播紀錄才會開始寫入 push_logs。

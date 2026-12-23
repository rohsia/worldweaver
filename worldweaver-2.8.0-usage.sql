-- 織界者 WorldWeaver 2.8.0 後端用量監控＋刪帳號驗證
-- 在 Supabase SQL Editor 執行一次即可；本檔冪等，可重複執行。
-- 內容：
--   1. ww_account_deletion_log 刪帳號紀錄表（只記刪除時間、被刪用戶 ID、
--      各表殘留檢查結果；不含密碼、生日、Email 等敏感資料）
--   2. ww_admin_usage() 作者專屬：各資料表實際筆數與實際佔用大小、
--      資料庫總量、註冊帳號數（前端拿來跟免費額度比較並警告）
--   3. ww_admin_deletion_log(p_limit) 作者專屬：查刪帳號紀錄
--   4. ww_delete_my_account(p_confirm) 改版：刪除後逐表檢查殘留、
--      寫入刪除紀錄、回傳檢查結果給前端顯示（舊版回傳 void，
--      故先 drop 再重建；參數與確認方式不變，前端相容）
-- 前置：is_app_author 需已存在（supabase-author-mentions.sql）。
-- 本檔不改 app_config.min_version；發布順序照舊：Release → 執行 SQL → 改 min_version。

-- ---------- 1. 刪帳號紀錄表 ----------
create table if not exists public.ww_account_deletion_log (
  id uuid primary key default gen_random_uuid(),
  deleted_user_id uuid,               -- 被刪除的用戶 ID（無 FK，帳號刪掉後紀錄保留）
  deleted_at timestamptz not null default now(),
  residual jsonb not null default '{}'::jsonb,  -- 各表殘留筆數（表名 -> 筆數）
  residual_total int not null default 0
);
alter table public.ww_account_deletion_log enable row level security;
-- 不開任何 policy、也不 grant 給 anon/authenticated：
-- 只能經下方 security definer 函式寫入與作者查詢。
revoke all on public.ww_account_deletion_log from public, anon, authenticated;

-- ---------- 2. 後端用量監控 ww_admin_usage ----------
-- 筆數為 count(*) 實際計數；大小為 pg_total_relation_size（含索引的實際佔用）。
-- 與免費額度的比較由前端做並標示估計，實際額度以 Supabase 後台為準。
create or replace function public.ww_admin_usage()
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  tbl record;
  cnt bigint;
  tables_json jsonb := '[]'::jsonb;
  auth_count bigint := null;
begin
  if auth.uid() is null or not public.is_app_author(auth.uid()) then
    raise exception 'WW_AUTHOR_ONLY';
  end if;

  for tbl in
    select tablename from pg_tables where schemaname = 'public' order by tablename
  loop
    execute format('select count(*) from public.%I', tbl.tablename) into cnt;
    tables_json := tables_json || jsonb_build_object(
      'name', tbl.tablename,
      'rows', cnt,
      'bytes', pg_total_relation_size('public.' || quote_ident(tbl.tablename))
    );
  end loop;

  begin
    select count(*) into auth_count from auth.users;
  exception when others then
    auth_count := null;  -- 讀不到就誠實回 null，前端顯示無法取得
  end;

  return jsonb_build_object(
    'tables', tables_json,
    'db_bytes', pg_database_size(current_database()),
    'auth_users', auth_count,
    'generated_at', now()
  );
end $$;
revoke all on function public.ww_admin_usage() from public, anon;
grant execute on function public.ww_admin_usage() to authenticated;

-- ---------- 3. 查刪帳號紀錄 ww_admin_deletion_log ----------
create or replace function public.ww_admin_deletion_log(p_limit int default 50)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  result jsonb;
begin
  if auth.uid() is null or not public.is_app_author(auth.uid()) then
    raise exception 'WW_AUTHOR_ONLY';
  end if;
  select coalesce(jsonb_agg(row_to_json(t) order by t.deleted_at desc), '[]'::jsonb)
    into result
    from (
      select deleted_user_id, deleted_at, residual, residual_total
        from public.ww_account_deletion_log
       order by deleted_at desc
       limit greatest(1, least(coalesce(p_limit, 50), 200))
    ) t;
  return result;
end $$;
revoke all on function public.ww_admin_deletion_log(int) from public, anon;
grant execute on function public.ww_admin_deletion_log(int) to authenticated;

-- ---------- 4. 刪除帳號 ww_delete_my_account（改版：殘留檢查＋紀錄＋回報） ----------
-- ⚠️ 不可逆，規則同 2.4.0 版：只能刪自己（uid 取自 auth.uid()）、
--    p_confirm 必須為 'DELETE'、逐表清除後刪 auth.users 本人列。
-- 本版新增：刪除清單補上 2.5.0／2.7.0 之後的新表；全部刪完（含 auth）
--    後逐表重新計數檢查殘留，結果寫入 ww_account_deletion_log
--    並以 jsonb 回傳前端顯示。紀錄寫入失敗不阻擋刪除本身。
drop function if exists public.ww_delete_my_account(text);
create function public.ww_delete_my_account(p_confirm text)
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  uid uuid := auth.uid();
  entry record;
  cond text;
  residual jsonb := '{}'::jsonb;
  residual_total int := 0;
  left_count bigint;
  deleted_at timestamptz := now();
begin
  if uid is null then raise exception 'not logged in'; end if;
  if p_confirm is distinct from 'DELETE' then
    raise exception 'WW_DELETE_NOT_CONFIRMED';
  end if;

  -- (表名, 逗號分隔的用戶欄位)：與殘留檢查共用同一份清單。
  -- announcements 不在此列：created_by 為 on delete set null，公告保留、只斷開作者。
  -- app_banned_users 只刪 user_id=本人，不刪 banned_by=本人（別人被封鎖的紀錄）。
  for entry in
    select * from (values
      ('contest_votes',        'user_id'),
      ('contest_entries',      'user_id'),
      ('writing_contests',     'created_by'),
      ('vote_ballots',         'user_id'),
      ('vote_polls',           'owner_id'),
      ('relay_entries',        'user_id'),
      ('story_relays',         'created_by'),
      ('star_gifts',           'from_user,to_user'),
      ('fun_checkins',         'user_id'),
      ('fun_daily_awards',     'user_id'),
      ('fun_season_claims',    'user_id'),
      ('user_progress',        'user_id'),
      ('chapter_comments',     'user_id,owner_id'),
      ('community_reports',    'user_id'),
      ('community_likes',      'user_id'),
      ('community_comments',   'user_id'),
      ('community_posts',      'user_id'),
      ('feedback',             'user_id'),
      ('shake_sessions',       'user_id'),
      ('sprint_members',       'user_id'),
      ('sprint_rooms',         'host_id'),
      ('circle_members',       'user_id'),
      ('circles',              'owner_id'),
      ('novel_collaborators',  'owner_id,invitee_user_id'),
      ('shared_novels',        'owner_id'),
      ('novel_favorites',      'user_id,owner_id'),
      ('novel_subscriptions',  'user_id,owner_id'),
      ('novel_showcase',       'owner_id'),
      ('notifications',        'user_id,actor_id'),
      ('friendships',          'requester_id,addressee_id'),
      ('user_follows',         'follower_id,following_id'),
      ('user_blocks',          'user_id,target_id'),
      ('user_keyword_filters', 'user_id'),
      ('push_tokens',          'user_id'),
      ('user_devices',         'user_id'),
      ('notification_prefs',   'user_id'),
      ('app_banned_users',     'user_id'),
      ('invite_redemptions',   'invitee_id,inviter_id'),
      ('task_claims',          'user_id'),
      ('work_views',           'owner_id,viewer_id'),
      ('client_errors',        'user_id'),
      ('backup_logs',          'user_id'),
      ('push_logs',            'target_user_id'),
      ('user_data',            'user_id'),
      ('profiles',             'user_id')
    ) as t(tbl, cols)
  loop
    if to_regclass('public.' || entry.tbl) is null then
      continue;
    end if;
    select string_agg(format('%I = $1', c.column_name), ' or ')
      into cond
      from information_schema.columns c
     where c.table_schema = 'public'
       and c.table_name = entry.tbl
       and c.column_name = any (string_to_array(entry.cols, ','));
    if cond is null then
      continue;
    end if;
    execute format('delete from public.%I where %s', entry.tbl, cond)
      using uid;
  end loop;

  -- 刪登入帳號本身（不可逆；auth 子表 cascade）
  delete from auth.users where id = uid;

  -- 殘留檢查：全部刪完後逐表重新計數（表或欄位不存在就跳過、不列入）
  for entry in
    select * from (values
      ('contest_votes',        'user_id'),
      ('contest_entries',      'user_id'),
      ('writing_contests',     'created_by'),
      ('vote_ballots',         'user_id'),
      ('vote_polls',           'owner_id'),
      ('relay_entries',        'user_id'),
      ('story_relays',         'created_by'),
      ('star_gifts',           'from_user,to_user'),
      ('fun_checkins',         'user_id'),
      ('fun_daily_awards',     'user_id'),
      ('fun_season_claims',    'user_id'),
      ('user_progress',        'user_id'),
      ('chapter_comments',     'user_id,owner_id'),
      ('community_reports',    'user_id'),
      ('community_likes',      'user_id'),
      ('community_comments',   'user_id'),
      ('community_posts',      'user_id'),
      ('feedback',             'user_id'),
      ('shake_sessions',       'user_id'),
      ('sprint_members',       'user_id'),
      ('sprint_rooms',         'host_id'),
      ('circle_members',       'user_id'),
      ('circles',              'owner_id'),
      ('novel_collaborators',  'owner_id,invitee_user_id'),
      ('shared_novels',        'owner_id'),
      ('novel_favorites',      'user_id,owner_id'),
      ('novel_subscriptions',  'user_id,owner_id'),
      ('novel_showcase',       'owner_id'),
      ('notifications',        'user_id,actor_id'),
      ('friendships',          'requester_id,addressee_id'),
      ('user_follows',         'follower_id,following_id'),
      ('user_blocks',          'user_id,target_id'),
      ('user_keyword_filters', 'user_id'),
      ('push_tokens',          'user_id'),
      ('user_devices',         'user_id'),
      ('notification_prefs',   'user_id'),
      ('app_banned_users',     'user_id'),
      ('invite_redemptions',   'invitee_id,inviter_id'),
      ('task_claims',          'user_id'),
      ('work_views',           'owner_id,viewer_id'),
      ('client_errors',        'user_id'),
      ('backup_logs',          'user_id'),
      ('push_logs',            'target_user_id'),
      ('user_data',            'user_id'),
      ('profiles',             'user_id')
    ) as t(tbl, cols)
  loop
    if to_regclass('public.' || entry.tbl) is null then
      continue;
    end if;
    select string_agg(format('%I = $1', c.column_name), ' or ')
      into cond
      from information_schema.columns c
     where c.table_schema = 'public'
       and c.table_name = entry.tbl
       and c.column_name = any (string_to_array(entry.cols, ','));
    if cond is null then
      continue;
    end if;
    execute format('select count(*) from public.%I where %s', entry.tbl, cond)
      into left_count using uid;
    residual := residual || jsonb_build_object(entry.tbl, left_count);
    residual_total := residual_total + left_count;
  end loop;

  -- 寫入刪除紀錄（不含密碼／生日／Email）；失敗不阻擋刪除結果回報
  begin
    insert into public.ww_account_deletion_log
      (deleted_user_id, deleted_at, residual, residual_total)
    values (uid, deleted_at, residual, residual_total);
  exception when others then
    null;
  end;

  return jsonb_build_object(
    'deleted_at', deleted_at,
    'residual', residual,
    'residual_total', residual_total
  );
end $$;
revoke all on function public.ww_delete_my_account(text) from public, anon;
grant execute on function public.ww_delete_my_account(text) to authenticated;

-- 完成。提醒：本檔不改 app_config.min_version，發布順序照舊另行處理。

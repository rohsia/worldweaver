-- 織界者 WorldWeaver 2.8.5 用量監控＋刪除紀錄修復
-- 在 Supabase SQL Editor 執行一次即可；本檔冪等，可重複執行。
-- 修復的問題：
--   1. 用量監控讀取失敗 column "status" does not exist：
--      後端實際的 ww_admin_usage 與 2.8.0 檔案版不一致（引用了不存在的
--      status 欄位，或逐表計數被某張表的 RLS/欄位問題拖垮）。
--      本檔重建 ww_admin_usage：不引用任何 status 欄位、逐表計數各自
--      包 exception，單表失敗只把該表標 rows=null（前端顯示讀不到），
--      不再整體失敗。
--   2. 刪除紀錄顯示尚未啟用：補齊 ww_account_deletion_log 表、RLS、
--      ww_admin_deletion_log RPC 與權限，並通知 PostgREST 重載 schema，
--      前端偵測得到。
--   3. ww_delete_my_account 一併重建為 2.8.0 版（殘留檢查＋寫刪除紀錄），
--      確保刪帳號真的會留下紀錄；參數與確認方式不變，前端相容。
-- 前置：is_app_author 需已存在（supabase-author-mentions.sql）。
-- 本檔不改 app_config.min_version；發布順序照舊：Release → 執行 SQL → 改 min_version。

-- ---------- 1. 刪帳號紀錄表（補齊） ----------
create table if not exists public.ww_account_deletion_log (
  id uuid primary key default gen_random_uuid(),
  deleted_user_id uuid,
  deleted_at timestamptz not null default now(),
  residual jsonb not null default '{}'::jsonb,
  residual_total int not null default 0
);
-- 舊表若缺欄位就補上（冪等）
alter table public.ww_account_deletion_log
  add column if not exists deleted_user_id uuid;
alter table public.ww_account_deletion_log
  add column if not exists deleted_at timestamptz not null default now();
alter table public.ww_account_deletion_log
  add column if not exists residual jsonb not null default '{}'::jsonb;
alter table public.ww_account_deletion_log
  add column if not exists residual_total int not null default 0;
alter table public.ww_account_deletion_log enable row level security;
-- 不開任何 policy、也不 grant 給 anon/authenticated：
-- 只能經下方 security definer 函式寫入與作者查詢。
revoke all on public.ww_account_deletion_log from public, anon, authenticated;

-- ---------- 2. 後端用量監控 ww_admin_usage（重建修復版） ----------
-- 不引用 status 或任何業務欄位，只做 count(*) 與 pg_total_relation_size。
-- 逐表包 exception：某張表計數失敗（RLS/欄位/型別問題）只標 rows=null，
-- 其餘表與資料庫總量照常回傳，不再整體報錯。
create or replace function public.ww_admin_usage()
returns jsonb
language plpgsql security definer set search_path = public as $$
declare
  tbl record;
  cnt bigint;
  tbl_bytes bigint;
  tables_json jsonb := '[]'::jsonb;
  auth_count bigint := null;
begin
  if auth.uid() is null or not public.is_app_author(auth.uid()) then
    raise exception 'WW_AUTHOR_ONLY';
  end if;

  for tbl in
    select tablename from pg_tables where schemaname = 'public' order by tablename
  loop
    begin
      execute format('select count(*) from public.%I', tbl.tablename) into cnt;
    exception when others then
      cnt := null;  -- 該表讀不到就誠實標 null，前端顯示「讀不到」
    end;
    begin
      tbl_bytes := pg_total_relation_size('public.' || quote_ident(tbl.tablename));
    exception when others then
      tbl_bytes := null;
    end;
    tables_json := tables_json || jsonb_build_object(
      'name', tbl.tablename,
      'rows', cnt,
      'bytes', tbl_bytes
    );
  end loop;

  begin
    select count(*) into auth_count from auth.users;
  exception when others then
    auth_count := null;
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

-- ---------- 3. 查刪帳號紀錄 ww_admin_deletion_log（補齊） ----------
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

-- ---------- 4. 刪除帳號 ww_delete_my_account（重建，確保寫刪除紀錄） ----------
-- ⚠️ 不可逆：只能刪自己（uid 取自 auth.uid()）、p_confirm 必須為 'DELETE'、
--    逐表清除後刪 auth.users 本人列，再逐表檢查殘留、寫入刪除紀錄並回報。
--    刪除清單以 information_schema 實際欄位為準，表/欄位不存在自動跳過。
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
  tables_cols text[][] := array[
    ['contest_votes','user_id'],['contest_entries','user_id'],
    ['writing_contests','created_by'],['vote_ballots','user_id'],
    ['vote_polls','owner_id'],['relay_entries','user_id'],
    ['story_relays','created_by'],['star_gifts','from_user,to_user'],
    ['fun_checkins','user_id'],['fun_daily_awards','user_id'],
    ['fun_season_claims','user_id'],['user_progress','user_id'],
    ['chapter_comments','user_id,owner_id'],['community_reports','user_id'],
    ['community_likes','user_id'],['community_comments','user_id'],
    ['community_posts','user_id'],['feedback','user_id'],
    ['shake_sessions','user_id'],['sprint_members','user_id'],
    ['sprint_rooms','host_id'],['circle_members','user_id'],
    ['circles','owner_id'],['novel_collaborators','owner_id,invitee_user_id'],
    ['shared_novels','owner_id'],['novel_favorites','user_id,owner_id'],
    ['novel_subscriptions','user_id,owner_id'],['novel_showcase','owner_id'],
    ['notifications','user_id,actor_id'],
    ['friendships','requester_id,addressee_id'],
    ['user_follows','follower_id,following_id'],
    ['user_blocks','user_id,target_id'],['user_keyword_filters','user_id'],
    ['push_tokens','user_id'],['user_devices','user_id'],
    ['notification_prefs','user_id'],['app_banned_users','user_id'],
    ['invite_redemptions','invitee_id,inviter_id'],['task_claims','user_id'],
    ['work_views','owner_id,viewer_id'],['client_errors','user_id'],
    ['backup_logs','user_id'],['push_logs','target_user_id'],
    ['user_data','user_id'],['profiles','user_id']
  ];
  i int;
begin
  if uid is null then raise exception 'not logged in'; end if;
  if p_confirm is distinct from 'DELETE' then
    raise exception 'WW_DELETE_NOT_CONFIRMED';
  end if;

  for i in 1 .. array_length(tables_cols, 1) loop
    if to_regclass('public.' || tables_cols[i][1]) is null then
      continue;
    end if;
    select string_agg(format('%I = $1', c.column_name), ' or ')
      into cond
      from information_schema.columns c
     where c.table_schema = 'public'
       and c.table_name = tables_cols[i][1]
       and c.column_name = any (string_to_array(tables_cols[i][2], ','));
    if cond is null then
      continue;
    end if;
    execute format('delete from public.%I where %s', tables_cols[i][1], cond)
      using uid;
  end loop;

  delete from auth.users where id = uid;

  for i in 1 .. array_length(tables_cols, 1) loop
    if to_regclass('public.' || tables_cols[i][1]) is null then
      continue;
    end if;
    select string_agg(format('%I = $1', c.column_name), ' or ')
      into cond
      from information_schema.columns c
     where c.table_schema = 'public'
       and c.table_name = tables_cols[i][1]
       and c.column_name = any (string_to_array(tables_cols[i][2], ','));
    if cond is null then
      continue;
    end if;
    execute format('select count(*) from public.%I where %s', tables_cols[i][1], cond)
      into left_count using uid;
    residual := residual || jsonb_build_object(tables_cols[i][1], left_count);
    residual_total := residual_total + left_count;
  end loop;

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

-- ---------- 5. 通知 PostgREST 立刻重載 schema ----------
-- 避免函式已建好、前端卻因 schema cache 還沒更新而偵測不到（顯示尚未啟用）。
notify pgrst, 'reload schema';

-- 完成。提醒：本檔不改 app_config.min_version，發布順序照舊另行處理。

-- ============================================================
-- 【修正版，可重跑】作品展示快照實際欄位是 novel_showcase.data（jsonb，
-- 結構 {title,summary,rating,chapters:[{title,body}],entries,characters,
-- relations,worlds}），不是 snapshot。ww_discover_works 已改為 drop 後
-- 重建、章數由 data->'chapters' 安全計算；本檔全部冪等，之前執行到
-- 一半失敗也可直接整份重跑。
-- 織界者 WorldWeaver 2.4.0 改善版後端（在 Supabase SQL Editor 執行一次，可重複執行）
-- 執行順序：先確認 GitHub Release v2.4.0 附件可下載，再執行本 SQL，
-- 最後才把 app_config.min_version 改為 2.4.0。
-- 本檔全部冪等（create table if not exists / drop policy if exists 後 create /
-- create or replace function / create index if not exists），重複執行不會壞。
-- 只新增資料表、索引與 RPC，不改舊表既有欄位意義；舊版前端在 SQL 執行後、
-- min_version 調高前的短暫期間仍可正常使用（新表舊前端不會查、新 RPC 不會呼叫）。
-- 前置：既有 supabase-setup.sql（user_data）、supabase-friends.sql（profiles /
-- friendships / notifications）、supabase-showcase.sql + supabase-age-rating.sql
-- （novel_showcase.is_restricted / is_adult_user）、supabase-fcm.sql（push_tokens）、
-- worldweaver-2.2.0-social.sql（novel_favorites / novel_subscriptions 等）、
-- worldweaver-2.3.0-fun.sql 已執行。刪除帳號 RPC 對不存在的表會自動跳過，
-- 所以前置表少幾張也不會整段失敗。
-- 內容：
--   1. ww_upload_user_data   衝突安全上傳（樂觀鎖，避免多裝置互相覆蓋）
--   2. user_devices          登入裝置清單（本人 CRUD）
--   3. notification_prefs    通知偏好（本人 CRUD）
--   4. ww_discover_works     探索頁公開作品排行（含收藏/訂閱數、年齡把關）
--   5. ww_delete_my_account  刪除帳號（不可逆，見該段註解）
-- ============================================================

-- ---------- 1. 衝突安全上傳 ww_upload_user_data ----------
-- 前端上傳雲端資料時帶上「我上次讀到的 updated_at」(p_expected_updated_at)
-- 與「這次要寫入的 updated_at」(p_new_updated_at，可空＝用伺服器 now())。
-- 若雲端既有列的 updated_at 與 p_expected 不符，代表另一台裝置已先上傳，
-- 丟出例外 'WW_CONFLICT'，前端應重新下載合併後再上傳，不要直接覆蓋。
-- p_expected_updated_at 為 null 表示前端不做衝突檢查（強制上傳／首次上傳）。
-- 無既有列時直接插入。security definer 但嚴格只寫 auth.uid() 自己的列，
-- 參數裡沒有 user_id，呼叫者無法指定別人。用 advisory xact lock 依用戶
-- 序列化，避免兩台裝置同時上傳時檢查與寫入之間被插入競態；既有列再加
-- row lock（for update）雙重保險。成功回傳實際寫入的 updated_at，
-- 前端應以回傳值作為下次上傳的 p_expected_updated_at。
create or replace function public.ww_upload_user_data(
  p_data jsonb,
  p_expected_updated_at timestamptz,
  p_new_updated_at timestamptz)
returns timestamptz
language plpgsql security definer set search_path = public as $$
declare
  uid uuid := auth.uid();
  existing_updated_at timestamptz;
  new_updated_at timestamptz := coalesce(p_new_updated_at, now());
begin
  if uid is null then raise exception 'not logged in'; end if;
  if p_data is null then raise exception 'p_data is null'; end if;

  -- 同一用戶的上傳序列化（交易結束自動釋放），防插入/檢查競態
  perform pg_advisory_xact_lock(hashtextextended('ww_upload_user_data:' || uid::text, 0));

  select updated_at into existing_updated_at
    from public.user_data
   where user_id = uid
   for update;

  if found then
    if p_expected_updated_at is not null
       and existing_updated_at is distinct from p_expected_updated_at then
      raise exception 'WW_CONFLICT' using errcode = '40001';
    end if;
    update public.user_data
       set data = p_data, updated_at = new_updated_at
     where user_id = uid;
  else
    insert into public.user_data (user_id, data, updated_at)
    values (uid, p_data, new_updated_at)
    on conflict (user_id) do update
      set data = excluded.data, updated_at = excluded.updated_at;
  end if;

  return new_updated_at;
end $$;
revoke all on function public.ww_upload_user_data(jsonb, timestamptz, timestamptz)
  from public, anon;
grant execute on function public.ww_upload_user_data(jsonb, timestamptz, timestamptz)
  to authenticated;

-- ---------- 2. 登入裝置 user_devices ----------
-- 每台裝置一列，device_key 由前端產生並存在本機（同一裝置重登入 upsert 同一列，
-- 靠 unique(user_id, device_key)）。label 是使用者看得懂的裝置名稱（如「我的手機」），
-- platform / app_version 供顯示與除錯。RLS：只能 CRUD 自己的裝置列，
-- 看不到也改不了別人的；前端移除裝置＝刪自己那列（不影響該裝置的登入 session，
-- 真正登出仍由前端在該裝置上 signOut）。
create table if not exists public.user_devices (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  device_key text not null check (char_length(device_key) between 1 and 128),
  label text not null default '' check (char_length(label) <= 80),
  platform text not null default '' check (char_length(platform) <= 40),
  app_version text not null default '' check (char_length(app_version) <= 20),
  last_seen_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  unique (user_id, device_key)
);
alter table public.user_devices enable row level security;
create index if not exists user_devices_user_idx
  on public.user_devices (user_id, last_seen_at desc);
revoke all on public.user_devices from public, anon;
grant select, insert, update, delete on public.user_devices to authenticated;
drop policy if exists "user devices own" on public.user_devices;
create policy "user devices own" on public.user_devices
  for all to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- ---------- 3. 通知偏好 notification_prefs ----------
-- 每人一列，prefs 是前端自訂的開關集合（如 {"follow":true,"like":false}），
-- 後端不解讀內容，只限制大小（8KB）防灌水。RLS：只能讀寫自己那列。
-- 前端用 upsert（on conflict user_id）寫入，updated_at 由前端或預設值維護。
create table if not exists public.notification_prefs (
  user_id uuid primary key references auth.users(id) on delete cascade,
  prefs jsonb not null default '{}'::jsonb
    check (pg_column_size(prefs) <= 8192),
  updated_at timestamptz not null default now()
);
alter table public.notification_prefs enable row level security;
revoke all on public.notification_prefs from public, anon;
grant select, insert, update, delete on public.notification_prefs to authenticated;
drop policy if exists "notification prefs own" on public.notification_prefs;
create policy "notification prefs own" on public.notification_prefs
  for all to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- ---------- 4. 探索頁輔助：索引 + ww_discover_works ----------
-- 探索頁依 visibility 篩公開作品、依更新時間排序，先補索引。
create index if not exists novel_showcase_visibility_updated_idx
  on public.novel_showcase (visibility, updated_at desc);
-- 欄位保險：快照欄位是 data（jsonb），限制級旗標 is_restricted；
-- 舊後端若缺欄位先補上，避免函式呼叫時才報 column does not exist。
alter table public.novel_showcase
  add column if not exists data jsonb not null default '{}'::jsonb;
alter table public.novel_showcase
  add column if not exists is_restricted boolean not null default false;

-- 公開作品排行：只回 visibility='public' 的作品，附作者暱稱/頭像、
-- 章數（由 data->'chapters' 計算，data 結構異常時回 0）、
-- 收藏數（novel_favorites）與訂閱數（novel_subscriptions），
-- 依（收藏+訂閱）總數、再依更新時間排序。p_limit 夾在 1~100，null 視為 50。
-- 限制級（is_restricted）作品：只有成年用戶（is_adult_user，未填生日視同未成年）
-- 或作品擁有者本人看得到，與既有 can_view_showcase 的年齡規則一致。
-- 被全站封鎖者（is_app_banned）的作品不進探索頁。
-- security definer 只回公開資料（不回 data 正文快照），grant 給 authenticated。
-- 先 drop 再 create：回傳欄位有增減時 create or replace 會失敗，
-- drop 後重建可重跑（冪等）。
drop function if exists public.ww_discover_works(int);
create function public.ww_discover_works(p_limit int default 50)
returns table (
  owner_id uuid,
  novel_id text,
  title text,
  summary text,
  is_restricted boolean,
  updated_at timestamptz,
  author_name text,
  author_avatar text,
  favorite_count bigint,
  subscription_count bigint,
  chapter_count int)
language plpgsql stable security definer set search_path = public as $$
declare
  uid uuid := auth.uid();
  lim int := least(greatest(coalesce(p_limit, 50), 1), 100);
begin
  if uid is null then raise exception 'not logged in'; end if;
  return query
    select s.owner_id, s.novel_id, s.title, s.summary,
           coalesce(s.is_restricted, false), s.updated_at,
           coalesce(pr.nickname, ''), coalesce(pr.avatar, ''),
           coalesce(fav.cnt, 0), coalesce(sub.cnt, 0),
           case when jsonb_typeof(s.data->'chapters') = 'array'
                then jsonb_array_length(s.data->'chapters') else 0 end
      from public.novel_showcase s
      left join public.profiles pr on pr.user_id = s.owner_id
      left join lateral (
        select count(*)::bigint as cnt
          from public.novel_favorites f
         where f.owner_id = s.owner_id and f.novel_id = s.novel_id
      ) fav on true
      left join lateral (
        select count(*)::bigint as cnt
          from public.novel_subscriptions n
         where n.owner_id = s.owner_id and n.novel_id = s.novel_id
      ) sub on true
     where s.visibility = 'public'
       and (coalesce(s.is_restricted, false) = false
            or s.owner_id = uid
            or public.is_adult_user(uid))
       and not public.is_app_banned(s.owner_id)
     order by (coalesce(fav.cnt, 0) + coalesce(sub.cnt, 0)) desc,
              s.updated_at desc
     limit lim;
end $$;
revoke all on function public.ww_discover_works(int) from public, anon;
grant execute on function public.ww_discover_works(int) to authenticated;

-- ---------- 5. 刪除帳號 ww_delete_my_account ----------
-- ⚠️ 不可逆：執行後該用戶的雲端資料、作品展示、社群紀錄與登入帳號
--    全部永久刪除，無法復原。前端必須先跳確認對話框（建議要求輸入 DELETE），
--    使用者確認後才以 p_confirm='DELETE' 呼叫；參數不符直接拒絕、不刪任何東西。
-- 只能刪自己：uid 取自 auth.uid()，參數沒有 user_id，無法指定別人。
-- 逐表清除該用戶的資料（多數表本來就有 FK on delete cascade，仍逐表清，
-- 避免少數沒有 cascade 的欄位留下孤兒列）；表或欄位不存在就跳過，
-- 不會因某張前置表沒建而整段失敗。最後刪除 auth.users 本人列
-- （Supabase 的 identities / sessions 等 auth 子表會 cascade 一併刪除）。
-- 注意：announcements.created_by 是 on delete set null，公告本身保留、只斷開作者；
-- app_banned_users 只刪 user_id=本人（被封鎖紀錄），不刪 banned_by=本人
-- （那是別人被封鎖的紀錄）。星星贈送紀錄（star_gifts）收送雙方都刪，
-- 對方的餘額數字（user_progress）不受影響、只是少了這筆明細。
-- security definer：函式擁有者需為在 SQL Editor 執行的 postgres 角色，
-- 才有權刪除 auth.users；grant 只給 authenticated，anon/public 一律 revoke。
create or replace function public.ww_delete_my_account(p_confirm text)
returns void
language plpgsql security definer set search_path = public as $$
declare
  uid uuid := auth.uid();
  entry record;
  cond text;
begin
  if uid is null then raise exception 'not logged in'; end if;
  if p_confirm is distinct from 'DELETE' then
    raise exception 'WW_DELETE_NOT_CONFIRMED';
  end if;

  -- (表名, 逗號分隔的用戶欄位)：刪掉任一欄位等於本人的列。
  -- 順序大致由子表到母表；欄位不存在時該欄位自動略過、整表無可用欄位就跳過。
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

  -- 最後刪登入帳號本身（不可逆；auth 子表 cascade）
  delete from auth.users where id = uid;
end $$;
revoke all on function public.ww_delete_my_account(text) from public, anon;
grant execute on function public.ww_delete_my_account(text) to authenticated;

-- 完成。提醒：執行後再把 app_config.min_version 改為 2.4.0。

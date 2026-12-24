-- 織界者 WorldWeaver 2.9.0 作者管理包
-- 內容：12 檢舉處理紀錄＋封鎖申訴、13 公告排程發布、14 用戶成長統計。
-- 在 Supabase SQL Editor 執行一次，可重複執行（冪等）。
-- 前置：supabase-author-mentions.sql（is_app_author / is_app_banned /
--       admin_set_user_banned）、supabase-announcements.sql（announcements）、
--       supabase-friends.sql（notifications / profiles）已執行。
-- 順序：先確認 GitHub Release v2.9.0 附件可下載，再執行本 SQL，
--       最後才把 app_config.min_version 改為 2.9.0。

-- ============================================================
-- 12-1) 封鎖申訴表：被封鎖者送出，作者審核。
--       直接存取全面封閉，一律經下方 RPC（security definer）把關。
-- ============================================================
create table if not exists public.ww_ban_appeals (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  body text not null check (char_length(body) between 1 and 1000),
  status text not null default 'pending'
    check (status in ('pending','approved','rejected')),
  decision_note text not null default '' check (char_length(decision_note) <= 500),
  decided_by uuid references auth.users(id) on delete set null,
  decided_at timestamptz,
  created_at timestamptz not null default now()
);
create index if not exists ww_ban_appeals_user_idx
  on public.ww_ban_appeals(user_id, created_at desc);
create index if not exists ww_ban_appeals_status_idx
  on public.ww_ban_appeals(status, created_at desc);
alter table public.ww_ban_appeals enable row level security;
revoke all on public.ww_ban_appeals from public, anon, authenticated;

-- ============================================================
-- 12-2) 處理紀錄（稽核）表：誰、何時、做了什麼、對象是誰。
--       只存暱稱與動作說明，不存 Email、生日、密碼等敏感資料。
-- ============================================================
create table if not exists public.ww_admin_audit_log (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id) on delete set null,
  actor_name text not null default '',
  action text not null,
  target_user_id uuid references auth.users(id) on delete set null,
  target_name text not null default '',
  detail text not null default '' check (char_length(detail) <= 500),
  created_at timestamptz not null default now()
);
create index if not exists ww_admin_audit_log_created_idx
  on public.ww_admin_audit_log(created_at desc);
alter table public.ww_admin_audit_log enable row level security;
revoke all on public.ww_admin_audit_log from public, anon, authenticated;

-- 內部寫紀錄小工具（不對外開放執行）
create or replace function public.ww_audit_write(
  p_actor uuid, p_action text, p_target uuid, p_detail text)
returns void language plpgsql security definer set search_path = public as $$
begin
  insert into public.ww_admin_audit_log
    (actor_id, actor_name, action, target_user_id, target_name, detail)
  values (
    p_actor,
    coalesce((select nickname from public.profiles where user_id = p_actor), ''),
    p_action,
    p_target,
    coalesce((select nickname from public.profiles where user_id = p_target), ''),
    left(coalesce(p_detail, ''), 500));
exception when others then
  null; -- 紀錄寫入失敗不拖垮原本的管理動作
end; $$;
revoke all on function public.ww_audit_write(uuid,text,uuid,text)
  from public, anon, authenticated;

-- 通知類型擴充：ban_appeal（有人申訴，通知作者）、appeal_decision（申訴結果）
alter table public.notifications drop constraint if exists notifications_type_check;
alter table public.notifications add constraint notifications_type_check
  check (type in ('comment','like','friend_request','friend_accept','mention',
                  'follow','novel_update','chapter_comment','contest_winner',
                  'star_gift','ban_appeal','appeal_decision'));

-- 12-3) 送出申訴：必須登入且目前被封鎖；同時只能有一件待審，
--       30 天內最多 3 件，防洗版。送出後通知所有作者帳號。
create or replace function public.ww_submit_ban_appeal(p_body text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  me uuid := auth.uid();
  clean text := btrim(coalesce(p_body, ''));
  new_id uuid;
  my_name text;
begin
  if me is null then
    raise exception '請先登入雲端帳號' using errcode = '42501';
  end if;
  if not public.is_app_banned(me) then
    raise exception '你的帳號目前沒有被封鎖，不需要申訴' using errcode = '42501';
  end if;
  if char_length(clean) < 1 or char_length(clean) > 1000 then
    raise exception '申訴內容請寫 1 到 1000 字' using errcode = '22023';
  end if;
  if exists (select 1 from public.ww_ban_appeals
             where user_id = me and status = 'pending') then
    raise exception '你已有一件申訴等待作者審核，請耐心等候結果'
      using errcode = '42501';
  end if;
  if (select count(*) from public.ww_ban_appeals
      where user_id = me and created_at > now() - interval '30 days') >= 3 then
    raise exception '申訴太頻繁：30 天內最多送出 3 件，請稍後再試'
      using errcode = '42501';
  end if;
  insert into public.ww_ban_appeals (user_id, body)
  values (me, clean) returning id into new_id;
  select nickname into my_name from public.profiles where user_id = me;
  perform public.ww_audit_write(me, 'appeal_submit', me, left(clean, 200));
  -- 通知作者（站內通知；推播由既有通知輪詢／FCM 路徑送達）
  insert into public.notifications (user_id, actor_id, actor_name, type, body)
  select p.user_id, me, coalesce(my_name, ''), 'ban_appeal',
         '送出封鎖申訴：' || left(clean, 120)
  from public.profiles p
  where p.is_author and p.user_id <> me;
  return jsonb_build_object('ok', true, 'id', new_id, 'status', 'pending');
end; $$;
revoke all on function public.ww_submit_ban_appeal(text) from public, anon;
grant execute on function public.ww_submit_ban_appeal(text) to authenticated;

-- 12-4) 看自己的申訴紀錄與結果
create or replace function public.ww_my_ban_appeals()
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare result jsonb;
begin
  if auth.uid() is null then
    raise exception '請先登入雲端帳號' using errcode = '42501';
  end if;
  select coalesce(jsonb_agg(row_to_json(a) order by a.created_at desc), '[]'::jsonb)
  into result from (
    select id, body, status, decision_note, decided_at, created_at
    from public.ww_ban_appeals
    where user_id = auth.uid()
    order by created_at desc limit 20
  ) a;
  return result;
end; $$;
revoke all on function public.ww_my_ban_appeals() from public, anon;
grant execute on function public.ww_my_ban_appeals() to authenticated;

-- 12-5) 作者看申訴清單（待審優先）
create or replace function public.admin_list_ban_appeals()
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare result jsonb;
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以查看申訴' using errcode = '42501';
  end if;
  select coalesce(jsonb_agg(row_to_json(a)
           order by (a.status = 'pending') desc, a.created_at desc), '[]'::jsonb)
  into result from (
    select ap.id, ap.user_id, ap.body, ap.status, ap.decision_note,
           ap.decided_at, ap.created_at,
           (select nickname from public.profiles where user_id = ap.user_id)
             as nickname,
           (select uid_code from public.profiles where user_id = ap.user_id)
             as uid_code,
           public.is_app_banned(ap.user_id) as still_banned
    from public.ww_ban_appeals ap
    order by (ap.status = 'pending') desc, ap.created_at desc
    limit 100
  ) a;
  return result;
end; $$;
revoke all on function public.admin_list_ban_appeals() from public, anon;
grant execute on function public.admin_list_ban_appeals() to authenticated;

-- 12-6) 作者審核申訴：核准＝解除封鎖；駁回＝維持封鎖。
--       結果通知申訴者，並留處理紀錄。
create or replace function public.admin_decide_ban_appeal(
  p_id uuid, p_approve boolean, p_note text default '')
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  ap public.ww_ban_appeals%rowtype;
  note text := left(btrim(coalesce(p_note, '')), 500);
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以審核申訴' using errcode = '42501';
  end if;
  select * into ap from public.ww_ban_appeals where id = p_id for update;
  if not found then
    raise exception '找不到這件申訴（可能已被處理）' using errcode = 'P0002';
  end if;
  if ap.status <> 'pending' then
    raise exception '這件申訴已經審核過了' using errcode = '42501';
  end if;
  update public.ww_ban_appeals
     set status = case when p_approve then 'approved' else 'rejected' end,
         decision_note = note, decided_by = auth.uid(), decided_at = now()
   where id = p_id;
  if p_approve then
    update public.profiles set is_banned = false, updated_at = now()
     where user_id = ap.user_id;
    delete from public.app_banned_users where user_id = ap.user_id;
  end if;
  perform public.ww_audit_write(auth.uid(),
    case when p_approve then 'appeal_approve' else 'appeal_reject' end,
    ap.user_id, note);
  insert into public.notifications (user_id, actor_id, actor_name, type, body)
  values (ap.user_id, auth.uid(),
          coalesce((select nickname from public.profiles
                    where user_id = auth.uid()), ''),
          'appeal_decision',
          case when p_approve
               then '你的封鎖申訴已核准，封鎖已解除，可以再次發文與留言了。'
               else '你的封鎖申訴未通過，封鎖維持。' end
          || case when note <> '' then '作者回覆：' || left(note, 150) else '' end);
  return jsonb_build_object('ok', true,
    'status', case when p_approve then 'approved' else 'rejected' end);
end; $$;
revoke all on function public.admin_decide_ban_appeal(uuid,boolean,text)
  from public, anon;
grant execute on function public.admin_decide_ban_appeal(uuid,boolean,text)
  to authenticated;

-- 12-7) 封鎖／解除封鎖留紀錄（重建既有函式，行為不變、多了稽核）
create or replace function public.admin_set_user_banned(
  target_user_id uuid, banned boolean)
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以封鎖用戶' using errcode = '42501';
  end if;
  if target_user_id = auth.uid() or public.is_app_author(target_user_id) then
    raise exception '不能封鎖作者本人' using errcode = '42501';
  end if;
  update public.profiles set is_banned = banned, updated_at = now()
   where user_id = target_user_id;
  if banned then
    insert into public.app_banned_users (user_id, banned_by)
    values (target_user_id, auth.uid()) on conflict (user_id) do nothing;
  else
    delete from public.app_banned_users where user_id = target_user_id;
  end if;
  perform public.ww_audit_write(auth.uid(),
    case when banned then 'ban' else 'unban' end, target_user_id, '');
  return true;
end; $$;
revoke all on function public.admin_set_user_banned(uuid,boolean)
  from public, anon;
grant execute on function public.admin_set_user_banned(uuid,boolean)
  to authenticated;

-- 12-8) 處理檢舉留紀錄：先記錄再刪除檢舉（前端改走這個 RPC，
--       未啟用時前端退回原本直接刪除，不中斷管理）
create or replace function public.admin_resolve_report(
  p_report_id uuid, p_action text default 'resolve')
returns boolean language plpgsql security definer set search_path = public as $$
declare
  rep record;
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以處理檢舉' using errcode = '42501';
  end if;
  select r.id, r.reason, r.post_id, r.comment_id,
         coalesce(cc.user_id, cp.user_id) as target_id,
         coalesce(cc.body, cp.title, cp.body, '') as target_text
    into rep
    from public.community_reports r
    left join public.community_posts cp on cp.id = r.post_id
    left join public.community_comments cc on cc.id = r.comment_id
   where r.id = p_report_id;
  if not found then
    return false;
  end if;
  perform public.ww_audit_write(auth.uid(),
    'report_' || left(coalesce(nullif(btrim(p_action), ''), 'resolve'), 30),
    rep.target_id,
    '檢舉原因：' || coalesce(rep.reason, '') || '；內容：'
      || left(coalesce(rep.target_text, ''), 150));
  delete from public.community_reports where id = p_report_id;
  return true;
end; $$;
revoke all on function public.admin_resolve_report(uuid,text) from public, anon;
grant execute on function public.admin_resolve_report(uuid,text) to authenticated;

-- 12-9) 通用管理紀錄：刪除被檢舉貼文／留言等動作由前端呼叫留痕
create or replace function public.ww_admin_log(
  p_action text, p_target_user_id uuid default null, p_detail text default '')
returns boolean language plpgsql security definer set search_path = public as $$
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以寫處理紀錄' using errcode = '42501';
  end if;
  perform public.ww_audit_write(auth.uid(),
    left(coalesce(nullif(btrim(p_action), ''), 'admin_action'), 60),
    p_target_user_id, p_detail);
  return true;
end; $$;
revoke all on function public.ww_admin_log(text,uuid,text) from public, anon;
grant execute on function public.ww_admin_log(text,uuid,text) to authenticated;

-- 12-10) 作者看處理紀錄
create or replace function public.admin_list_audit_log(p_limit int default 100)
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare result jsonb;
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以查看處理紀錄' using errcode = '42501';
  end if;
  select coalesce(jsonb_agg(row_to_json(a) order by a.created_at desc), '[]'::jsonb)
  into result from (
    select id, actor_id, actor_name, action, target_user_id, target_name,
           detail, created_at
    from public.ww_admin_audit_log
    order by created_at desc
    limit greatest(1, least(coalesce(p_limit, 100), 300))
  ) a;
  return result;
end; $$;
revoke all on function public.admin_list_audit_log(int) from public, anon;
grant execute on function public.admin_list_audit_log(int) to authenticated;

-- ============================================================
-- 13) 公告排程發布：announcements.publish_at。
--     null＝立即發布（舊公告相容）；未來時間＝排程中，
--     一般用戶讀不到，時間到自動顯示；作者隨時可看可取消（刪除）。
-- ============================================================
alter table public.announcements
  add column if not exists publish_at timestamptz;
create index if not exists announcements_publish_idx
  on public.announcements(publish_at);
drop policy if exists "announcements public read active" on public.announcements;
create policy "announcements public read active" on public.announcements
  for select to anon, authenticated
  using (
    (is_active = true and (publish_at is null or publish_at <= now()))
    or public.is_app_author(auth.uid()));

-- ============================================================
-- 14) 用戶成長統計（作者專屬）：註冊趨勢＋活躍估計。
--     資料來源誠實標示：註冊數來自 auth.users 建立時間；
--     活躍估計來自 user_devices 最後活動時間（有開 App 才登記，
--     是下限估計）；發文／留言數來自社群表。表不存在時回 null，
--     前端顯示「讀不到」，不編數字。
-- ============================================================
create or replace function public.ww_admin_growth_stats()
returns jsonb language plpgsql stable security definer set search_path = public as $$
declare
  result jsonb;
  active7 bigint := null;
  active30 bigint := null;
  posts7 bigint := null;
  comments7 bigint := null;
begin
  if not public.is_app_author(auth.uid()) then
    raise exception '只有作者可以查看用戶成長統計' using errcode = '42501';
  end if;
  if to_regclass('public.user_devices') is not null then
    execute 'select count(distinct user_id) from public.user_devices
              where last_seen_at >= now() - interval ''7 days''' into active7;
    execute 'select count(distinct user_id) from public.user_devices
              where last_seen_at >= now() - interval ''30 days''' into active30;
  end if;
  if to_regclass('public.community_posts') is not null then
    execute 'select count(*) from public.community_posts
              where created_at >= now() - interval ''7 days''' into posts7;
  end if;
  if to_regclass('public.community_comments') is not null then
    execute 'select count(*) from public.community_comments
              where created_at >= now() - interval ''7 days''' into comments7;
  end if;
  select jsonb_build_object(
    'generated_at', now(),
    'total_users', (select count(*) from auth.users),
    'total_profiles', (select count(*) from public.profiles),
    'registered_7d', (select count(*) from auth.users
                      where created_at >= now() - interval '7 days'),
    'registered_30d', (select count(*) from auth.users
                       where created_at >= now() - interval '30 days'),
    'registered_prev_7d', (select count(*) from auth.users
                           where created_at >= now() - interval '14 days'
                             and created_at < now() - interval '7 days'),
    'daily_30d', coalesce((
      select jsonb_agg(jsonb_build_object('day', d.day, 'count', d.cnt)
                       order by d.day)
      from (
        select gs::date as day,
               (select count(*) from auth.users u
                 where u.created_at >= gs and u.created_at < gs + interval '1 day')
                 as cnt
        from generate_series(
               date_trunc('day', now()) - interval '29 days',
               date_trunc('day', now()), interval '1 day') gs
      ) d), '[]'::jsonb),
    'active_7d', active7,
    'active_30d', active30,
    'posts_7d', posts7,
    'comments_7d', comments7,
    'banned_users', (select count(*) from public.profiles where is_banned),
    'pending_appeals', (select count(*) from public.ww_ban_appeals
                        where status = 'pending'),
    'sources', jsonb_build_object(
      'registered', 'auth.users 建立時間（實際註冊數）',
      'active', 'user_devices 最後活動時間去重（有開 App 才登記，下限估計）',
      'posts_comments', 'community_posts / community_comments 建立時間')
  ) into result;
  return result;
end; $$;
revoke all on function public.ww_admin_growth_stats() from public, anon;
grant execute on function public.ww_admin_growth_stats() to authenticated;

-- 讓 PostgREST 立刻重載 schema，前端不用等快取過期
notify pgrst, 'reload schema';

-- 完成。提醒：執行後再把 app_config.min_version 改為 2.9.0。

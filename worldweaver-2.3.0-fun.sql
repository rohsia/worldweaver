-- ============================================================
-- 織界者 WorldWeaver 2.3.0 娛樂版後端（在 Supabase SQL Editor 執行一次，可重複執行）
-- 執行順序：先確認 GitHub Release v2.3.0 附件可下載，再執行本 SQL，
-- 最後才把 app_config.min_version 改為 2.3.0。
-- 本檔只新增資料表與通知類型，不改舊表既有欄位意義；舊版前端在 SQL
-- 執行後、min_version 調高前的短暫期間仍可正常使用（新表舊前端不會查）。
-- 前置：2.2.0 社交版 SQL 已執行（profiles / notifications / novel_showcase /
-- user_follows / novel_favorites / contest_entries 等表與判定函式存在）。
-- 防刷原則：經驗與星星餘額只能經 security definer RPC 增減，前端沒有
-- 直接 UPDATE 權限；每日獎勵上限、自送星星限制、季節領取期間都在後端檢查。
-- ============================================================

-- ---------- 用戶娛樂進度（經驗／星星／簽到／排行榜參加） ----------
create table if not exists public.user_progress (
  user_id uuid primary key references auth.users(id) on delete cascade,
  xp integer not null default 0 check (xp >= 0),
  stars_balance integer not null default 0 check (stars_balance >= 0),
  stars_earned_total integer not null default 0 check (stars_earned_total >= 0),
  stars_sent_total integer not null default 0 check (stars_sent_total >= 0),
  stars_received_total integer not null default 0 check (stars_received_total >= 0),
  checkin_streak integer not null default 0 check (checkin_streak >= 0),
  checkin_total integer not null default 0 check (checkin_total >= 0),
  last_checkin date,
  week_xp integer not null default 0 check (week_xp >= 0),
  week_start date,
  leaderboard_optin boolean not null default false,
  relay_count integer not null default 0 check (relay_count >= 0),
  season_count integer not null default 0 check (season_count >= 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table public.user_progress enable row level security;
-- 只給 SELECT（自己的列）；增減一律走 RPC，避免前端直接改餘額灌水
revoke all on public.user_progress from public, anon, authenticated;
grant select on public.user_progress to authenticated;
drop policy if exists "progress select own" on public.user_progress;
create policy "progress select own" on public.user_progress
  for select to authenticated using (user_id = auth.uid());

create table if not exists public.fun_checkins (
  user_id uuid not null references auth.users(id) on delete cascade,
  checkin_date date not null,
  streak integer not null default 1 check (streak >= 1),
  xp_gained integer not null default 0 check (xp_gained >= 0),
  stars_gained integer not null default 0 check (stars_gained >= 0),
  created_at timestamptz not null default now(),
  primary key (user_id, checkin_date)
);
alter table public.fun_checkins enable row level security;
revoke all on public.fun_checkins from public, anon, authenticated;
grant select on public.fun_checkins to authenticated;
drop policy if exists "checkins select own" on public.fun_checkins;
create policy "checkins select own" on public.fun_checkins
  for select to authenticated using (user_id = auth.uid());

-- 每日活動獎勵計數（後端檢查上限用，前端不可讀寫）
create table if not exists public.fun_daily_awards (
  user_id uuid not null references auth.users(id) on delete cascade,
  award_date date not null,
  action text not null check (char_length(action) between 1 and 30),
  cnt integer not null default 0 check (cnt >= 0),
  primary key (user_id, award_date, action)
);
alter table public.fun_daily_awards enable row level security;
revoke all on public.fun_daily_awards from public, anon, authenticated;

-- ---------- 星星贈送紀錄 ----------
create table if not exists public.star_gifts (
  id uuid primary key default gen_random_uuid(),
  from_user uuid not null references auth.users(id) on delete cascade,
  to_user uuid not null references auth.users(id) on delete cascade,
  amount integer not null check (amount between 1 and 50),
  novel_id text not null default '' check (char_length(novel_id) <= 100),
  work_title text not null default '' check (char_length(work_title) <= 100),
  from_name text not null default '' check (char_length(from_name) <= 60),
  to_name text not null default '' check (char_length(to_name) <= 60),
  created_at timestamptz not null default now(),
  check (from_user <> to_user)
);
create index if not exists star_gifts_to_idx on public.star_gifts(to_user, created_at desc);
create index if not exists star_gifts_from_idx on public.star_gifts(from_user, created_at desc);
alter table public.star_gifts enable row level security;
revoke all on public.star_gifts from public, anon, authenticated;
grant select on public.star_gifts to authenticated;
drop policy if exists "star gifts select involved" on public.star_gifts;
create policy "star gifts select involved" on public.star_gifts
  for select to authenticated using (from_user = auth.uid() or to_user = auth.uid());

-- ---------- 故事接龍 ----------
create table if not exists public.story_relays (
  id uuid primary key default gen_random_uuid(),
  created_by uuid not null references auth.users(id) on delete cascade,
  creator_name text not null default '' check (char_length(creator_name) <= 60),
  title text not null check (char_length(title) between 1 and 60),
  opening text not null check (char_length(opening) between 10 and 1000),
  created_at timestamptz not null default now()
);
create index if not exists story_relays_created_idx on public.story_relays(created_at desc);
alter table public.story_relays enable row level security;
revoke all on public.story_relays from public, anon, authenticated;
grant select, insert, delete on public.story_relays to authenticated;
drop policy if exists "relays select all" on public.story_relays;
create policy "relays select all" on public.story_relays
  for select to authenticated using (true);
drop policy if exists "relays insert own" on public.story_relays;
create policy "relays insert own" on public.story_relays
  for insert to authenticated
  with check (created_by = auth.uid() and not public.is_app_banned());
drop policy if exists "relays delete own or author" on public.story_relays;
create policy "relays delete own or author" on public.story_relays
  for delete to authenticated
  using (created_by = auth.uid() or public.is_app_author());

create table if not exists public.relay_entries (
  id uuid primary key default gen_random_uuid(),
  relay_id uuid not null references public.story_relays(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  author_name text not null default '' check (char_length(author_name) <= 60),
  body text not null check (char_length(body) between 10 and 1000),
  created_at timestamptz not null default now()
);
create index if not exists relay_entries_relay_idx
  on public.relay_entries(relay_id, created_at asc);
alter table public.relay_entries enable row level security;
revoke all on public.relay_entries from public, anon, authenticated;
grant select, insert, delete on public.relay_entries to authenticated;
drop policy if exists "relay entries select all" on public.relay_entries;
create policy "relay entries select all" on public.relay_entries
  for select to authenticated using (true);
drop policy if exists "relay entries insert own" on public.relay_entries;
create policy "relay entries insert own" on public.relay_entries
  for insert to authenticated
  with check (user_id = auth.uid() and not public.is_app_banned());
drop policy if exists "relay entries delete own or author" on public.relay_entries;
create policy "relay entries delete own or author" on public.relay_entries
  for delete to authenticated
  using (user_id = auth.uid() or public.is_app_author());

-- 接龍段數同步到 user_progress.relay_count（成就統計用）
create or replace function public.fun_bump_relay_count()
returns trigger language plpgsql security definer set search_path = public as $$
begin
  insert into public.user_progress (user_id, relay_count)
  values (new.user_id, 1)
  on conflict (user_id) do update
    set relay_count = public.user_progress.relay_count + 1, updated_at = now();
  return new;
end $$;
drop trigger if exists relay_entries_bump_count on public.relay_entries;
create trigger relay_entries_bump_count
  after insert on public.relay_entries
  for each row execute function public.fun_bump_relay_count();

-- ---------- 角色人氣／結局走向投票 ----------
create table if not exists public.vote_polls (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  owner_name text not null default '' check (char_length(owner_name) <= 60),
  novel_id text not null check (char_length(novel_id) between 1 and 100),
  work_title text not null default '' check (char_length(work_title) <= 100),
  kind text not null check (kind in ('character','ending')),
  question text not null check (char_length(question) between 1 and 80),
  options jsonb not null check (jsonb_typeof(options) = 'array'
    and jsonb_array_length(options) between 2 and 8),
  counts jsonb not null default '[]'::jsonb,
  closed boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists vote_polls_created_idx on public.vote_polls(created_at desc);
alter table public.vote_polls enable row level security;
revoke all on public.vote_polls from public, anon, authenticated;
grant select, insert, delete on public.vote_polls to authenticated;
-- 只准改 closed（截止投票）；counts 只能由 fun_cast_vote 維護，前端改不了票數
grant update (closed) on public.vote_polls to authenticated;
drop policy if exists "polls select all" on public.vote_polls;
create policy "polls select all" on public.vote_polls
  for select to authenticated using (true);
-- 只能為自己已展示（公開或僅好友）的作品開投票
drop policy if exists "polls insert own showcase" on public.vote_polls;
create policy "polls insert own showcase" on public.vote_polls
  for insert to authenticated
  with check (owner_id = auth.uid() and not public.is_app_banned()
    and exists (select 1 from public.novel_showcase s
                where s.owner_id = auth.uid() and s.novel_id = vote_polls.novel_id));
drop policy if exists "polls update own" on public.vote_polls;
create policy "polls update own" on public.vote_polls
  for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
drop policy if exists "polls delete own or author" on public.vote_polls;
create policy "polls delete own or author" on public.vote_polls
  for delete to authenticated
  using (owner_id = auth.uid() or public.is_app_author());

create table if not exists public.vote_ballots (
  poll_id uuid not null references public.vote_polls(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  choice_idx integer not null check (choice_idx between 0 and 7),
  created_at timestamptz not null default now(),
  primary key (poll_id, user_id)
);
alter table public.vote_ballots enable row level security;
revoke all on public.vote_ballots from public, anon, authenticated;
grant select on public.vote_ballots to authenticated;
drop policy if exists "ballots select own" on public.vote_ballots;
create policy "ballots select own" on public.vote_ballots
  for select to authenticated using (user_id = auth.uid());

-- ---------- 季節活動領取紀錄 ----------
create table if not exists public.fun_season_claims (
  user_id uuid not null references auth.users(id) on delete cascade,
  season_key text not null check (char_length(season_key) between 3 and 40),
  created_at timestamptz not null default now(),
  primary key (user_id, season_key)
);
alter table public.fun_season_claims enable row level security;
revoke all on public.fun_season_claims from public, anon, authenticated;
grant select on public.fun_season_claims to authenticated;
drop policy if exists "season claims select own" on public.fun_season_claims;
create policy "season claims select own" on public.fun_season_claims
  for select to authenticated using (user_id = auth.uid());

-- ---------- 共用：確保進度列存在、本週經驗重置 ----------
create or replace function public.fun_ensure_progress(uid uuid)
returns public.user_progress
language plpgsql security definer set search_path = public as $$
declare
  row public.user_progress;
  monday date := (current_date - ((extract(isodow from current_date)::int) - 1));
begin
  insert into public.user_progress (user_id, week_start)
  values (uid, monday)
  on conflict (user_id) do nothing;
  update public.user_progress
     set week_xp = 0, week_start = monday, updated_at = now()
   where user_id = uid and (week_start is null or week_start < monday);
  select * into row from public.user_progress where user_id = uid;
  return row;
end $$;
revoke all on function public.fun_ensure_progress(uuid) from public, anon, authenticated;

create or replace function public.fun_grant(uid uuid, p_xp integer, p_stars integer)
returns void language plpgsql security definer set search_path = public as $$
begin
  perform public.fun_ensure_progress(uid);
  update public.user_progress
     set xp = xp + greatest(p_xp, 0),
         week_xp = week_xp + greatest(p_xp, 0),
         stars_balance = stars_balance + greatest(p_stars, 0),
         stars_earned_total = stars_earned_total + greatest(p_stars, 0),
         updated_at = now()
   where user_id = uid;
end $$;
revoke all on function public.fun_grant(uuid, integer, integer)
  from public, anon, authenticated;

-- ---------- RPC：我的進度 ----------
create or replace function public.fun_my_progress()
returns table (xp integer, stars_balance integer, stars_earned_total integer,
  stars_sent_total integer, stars_received_total integer,
  checkin_streak integer, checkin_total integer, checked_today boolean,
  week_xp integer, leaderboard_optin boolean,
  relay_count integer, season_count integer)
language plpgsql security definer set search_path = public as $$
declare row public.user_progress;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  row := public.fun_ensure_progress(auth.uid());
  return query select row.xp, row.stars_balance, row.stars_earned_total,
    row.stars_sent_total, row.stars_received_total,
    row.checkin_streak, row.checkin_total,
    (row.last_checkin = current_date), row.week_xp, row.leaderboard_optin,
    row.relay_count, row.season_count;
end $$;
revoke all on function public.fun_my_progress() from public, anon;
grant execute on function public.fun_my_progress() to authenticated;

-- ---------- RPC：每日簽到（經驗 +20、星星 +3，連續 7 天起星星 +5） ----------
create or replace function public.fun_checkin()
returns table (already boolean, streak integer,
  xp_gained integer, stars_gained integer)
language plpgsql security definer set search_path = public as $$
declare
  row public.user_progress;
  new_streak integer; gain_xp integer := 20; gain_stars integer := 3;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  if public.is_app_banned() then raise exception 'banned'; end if;
  row := public.fun_ensure_progress(auth.uid());
  if row.last_checkin = current_date then
    return query select true, row.checkin_streak, 0, 0; return;
  end if;
  if row.last_checkin = current_date - 1 then
    new_streak := row.checkin_streak + 1;
  else
    new_streak := 1;
  end if;
  if new_streak >= 7 then gain_stars := 5; end if;
  insert into public.fun_checkins (user_id, checkin_date, streak, xp_gained, stars_gained)
  values (auth.uid(), current_date, new_streak, gain_xp, gain_stars)
  on conflict (user_id, checkin_date) do nothing;
  if not found then
    return query select true, row.checkin_streak, 0, 0; return;
  end if;
  update public.user_progress
     set checkin_streak = new_streak, checkin_total = checkin_total + 1,
         last_checkin = current_date, updated_at = now()
   where user_id = auth.uid();
  perform public.fun_grant(auth.uid(), gain_xp, gain_stars);
  return query select false, new_streak, gain_xp, gain_stars;
end $$;
revoke all on function public.fun_checkin() from public, anon;
grant execute on function public.fun_checkin() to authenticated;

-- ---------- RPC：活動獎勵（每種活動每日上限，後端把關） ----------
create or replace function public.fun_award(p_action text)
returns table (granted boolean, xp_gained integer, stars_gained integer)
language plpgsql security definer set search_path = public as $$
declare
  cap integer; gain_xp integer; gain_stars integer; used integer;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  if public.is_app_banned() then raise exception 'banned'; end if;
  select c.cap, c.xp, c.stars into cap, gain_xp, gain_stars from (values
    ('draw',   3, 5, 1),
    ('names',  3, 3, 0),
    ('dice',   3, 3, 0),
    ('relay',  5, 10, 2),
    ('vote',   5, 3, 0),
    ('blind',  3, 5, 1)
  ) as c(action, cap, xp, stars) where c.action = p_action;
  if cap is null then
    return query select false, 0, 0; return;
  end if;
  insert into public.fun_daily_awards (user_id, award_date, action, cnt)
  values (auth.uid(), current_date, p_action, 0)
  on conflict (user_id, award_date, action) do nothing;
  select cnt into used from public.fun_daily_awards
   where user_id = auth.uid() and award_date = current_date and action = p_action
   for update;
  if used >= cap then
    return query select false, 0, 0; return;
  end if;
  update public.fun_daily_awards set cnt = cnt + 1
   where user_id = auth.uid() and award_date = current_date and action = p_action;
  perform public.fun_grant(auth.uid(), gain_xp, gain_stars);
  return query select true, gain_xp, gain_stars;
end $$;
revoke all on function public.fun_award(text) from public, anon;
grant execute on function public.fun_award(text) to authenticated;

-- ---------- RPC：送星星（自送擋下、餘額與每日送出上限後端檢查） ----------
create or replace function public.fun_send_stars(
  p_to uuid, p_amount integer, p_novel_id text default '', p_work_title text default '')
returns table (balance integer)
language plpgsql security definer set search_path = public as $$
declare
  row public.user_progress; sent_today integer;
  from_name text; to_name text;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  if public.is_app_banned() then raise exception 'banned'; end if;
  if p_to is null or p_to = auth.uid() then
    raise exception '不能送星星給自己';
  end if;
  if p_amount is null or p_amount < 1 or p_amount > 50 then
    raise exception '一次送 1～50 顆星星';
  end if;
  row := public.fun_ensure_progress(auth.uid());
  perform public.fun_ensure_progress(p_to);
  select coalesce(sum(amount), 0) into sent_today from public.star_gifts
   where from_user = auth.uid() and created_at >= current_date;
  if sent_today + p_amount > 100 then
    raise exception '今天送出的星星已達上限（每天最多 100 顆）';
  end if;
  update public.user_progress
     set stars_balance = stars_balance - p_amount,
         stars_sent_total = stars_sent_total + p_amount, updated_at = now()
   where user_id = auth.uid() and stars_balance >= p_amount
   returning * into row;
  if not found then raise exception '星星不夠，先簽到或玩活動賺星星吧'; end if;
  update public.user_progress
     set stars_balance = stars_balance + p_amount,
         stars_received_total = stars_received_total + p_amount, updated_at = now()
   where user_id = p_to;
  select nickname into from_name from public.profiles where user_id = auth.uid();
  select nickname into to_name from public.profiles where user_id = p_to;
  insert into public.star_gifts
    (from_user, to_user, amount, novel_id, work_title, from_name, to_name)
  values (auth.uid(), p_to, p_amount,
          left(coalesce(p_novel_id, ''), 100), left(coalesce(p_work_title, ''), 100),
          left(coalesce(from_name, ''), 60), left(coalesce(to_name, ''), 60));
  -- 通知收星星的人（走既有 notifications 與推播 webhook）
  insert into public.notifications (user_id, actor_id, actor_name, type, body, ref_owner_id, ref_novel_id)
  values (p_to, auth.uid(), left(coalesce(from_name, ''), 60), 'star_gift',
          coalesce(from_name, '一位讀者') || ' 送了 ' || p_amount || ' 顆星星給你' ||
          case when coalesce(p_work_title, '') <> ''
               then '的《' || left(p_work_title, 60) || '》' else '' end,
          p_to, nullif(left(coalesce(p_novel_id, ''), 100), ''));
  return query select row.stars_balance;
end $$;
revoke all on function public.fun_send_stars(uuid, integer, text, text)
  from public, anon;
grant execute on function public.fun_send_stars(uuid, integer, text, text)
  to authenticated;

-- ---------- RPC：投票（改選自動扣舊票加新票，counts 由後端維護） ----------
create or replace function public.fun_cast_vote(p_poll uuid, p_choice integer)
returns void language plpgsql security definer set search_path = public as $$
declare
  poll public.vote_polls; old_choice integer; new_counts jsonb; i integer;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  if public.is_app_banned() then raise exception 'banned'; end if;
  select * into poll from public.vote_polls where id = p_poll for update;
  if not found then raise exception '投票不存在'; end if;
  if poll.closed then raise exception '投票已截止'; end if;
  if p_choice < 0 or p_choice >= jsonb_array_length(poll.options) then
    raise exception '選項不存在';
  end if;
  select choice_idx into old_choice from public.vote_ballots
   where poll_id = p_poll and user_id = auth.uid();
  if old_choice is not null and old_choice = p_choice then return; end if;
  insert into public.vote_ballots (poll_id, user_id, choice_idx)
  values (p_poll, auth.uid(), p_choice)
  on conflict (poll_id, user_id) do update set choice_idx = excluded.choice_idx;
  new_counts := '[]'::jsonb;
  for i in 0 .. jsonb_array_length(poll.options) - 1 loop
    new_counts := new_counts || to_jsonb(
      (select count(*)::int from public.vote_ballots
        where poll_id = p_poll and choice_idx = i));
  end loop;
  update public.vote_polls set counts = new_counts where id = p_poll;
end $$;
revoke all on function public.fun_cast_vote(uuid, integer) from public, anon;
grant execute on function public.fun_cast_vote(uuid, integer) to authenticated;

-- ---------- RPC：排行榜參加設定與榜單（只顯示自願公開者） ----------
create or replace function public.fun_set_leaderboard_optin(p_on boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  perform public.fun_ensure_progress(auth.uid());
  update public.user_progress
     set leaderboard_optin = coalesce(p_on, false), updated_at = now()
   where user_id = auth.uid();
end $$;
revoke all on function public.fun_set_leaderboard_optin(boolean) from public, anon;
grant execute on function public.fun_set_leaderboard_optin(boolean) to authenticated;

create or replace function public.fun_leaderboard()
returns table (user_id uuid, nickname text, avatar text,
  xp integer, week_xp integer)
language plpgsql security definer set search_path = public as $$
declare monday date := (current_date - ((extract(isodow from current_date)::int) - 1));
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  return query
    select p.user_id, pr.nickname, pr.avatar, p.xp,
           case when p.week_start = monday then p.week_xp else 0 end
      from public.user_progress p
      left join public.profiles pr on pr.user_id = p.user_id
     where p.leaderboard_optin
     order by (case when p.week_start = monday then p.week_xp else 0 end) desc,
              p.xp desc
     limit 50;
end $$;
revoke all on function public.fun_leaderboard() from public, anon;
grant execute on function public.fun_leaderboard() to authenticated;

-- ---------- RPC：季節活動領取（期間由後端月份把關，每年一次） ----------
create or replace function public.fun_claim_season(p_season text)
returns table (already boolean, xp_gained integer, stars_gained integer)
language plpgsql security definer set search_path = public as $$
declare
  m integer := extract(month from current_date)::int;
  claim_key text; ok boolean := false;
begin
  if auth.uid() is null then raise exception 'not logged in'; end if;
  if public.is_app_banned() then raise exception 'banned'; end if;
  ok := case p_season
    when 'newyear'   then m = 1
    when 'sakura'    then m in (3, 4)
    when 'summer'    then m in (7, 8)
    when 'halloween' then m = 10
    when 'christmas' then m = 12
    else false end;
  if not ok then raise exception '這個季節活動現在不在期間內'; end if;
  claim_key := p_season || '-' || extract(year from current_date)::int;
  insert into public.fun_season_claims (user_id, season_key)
  values (auth.uid(), claim_key)
  on conflict (user_id, season_key) do nothing;
  if not found then
    return query select true, 0, 0; return;
  end if;
  perform public.fun_ensure_progress(auth.uid());
  update public.user_progress
     set season_count = season_count + 1, updated_at = now()
   where user_id = auth.uid();
  perform public.fun_grant(auth.uid(), 50, 10);
  return query select false, 50, 10;
end $$;
revoke all on function public.fun_claim_season(text) from public, anon;
grant execute on function public.fun_claim_season(text) to authenticated;

-- ---------- 通知類型擴充：star_gift ----------
alter table public.notifications drop constraint if exists notifications_type_check;
alter table public.notifications add constraint notifications_type_check
  check (type in ('comment','like','friend_request','friend_accept','mention',
                  'follow','novel_update','chapter_comment','contest_winner',
                  'star_gift'));

-- 完成。提醒：執行後再把 app_config.min_version 改為 2.3.0。

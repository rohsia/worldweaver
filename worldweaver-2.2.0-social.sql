-- ============================================================
-- 織界者 WorldWeaver 2.2.0 社交版後端（在 Supabase SQL Editor 執行一次，可重複執行）
-- 執行順序：先確認 GitHub Release v2.2.0 附件可下載，再執行本 SQL，
-- 最後才把 app_config.min_version 改為 2.2.0。
-- 本檔只新增資料表與欄位，不改舊表既有欄位意義；舊版前端在 SQL 執行後、
-- min_version 調高前的短暫期間仍可正常使用既有社群（新欄位都有預設值）。
-- 前置：既有 supabase-friends.sql、supabase-author-mentions.sql、
-- supabase-age-rating.sql 已執行（profiles / friendships / notifications /
-- community_posts / novel_showcase 等表存在）。本檔會以 create or replace
-- 重建 is_app_author / is_app_banned / is_adult_user 三個判定函式（邏輯不變）。
-- 私訊不在本版範圍，沒有建立任何私訊資料表。
-- ============================================================

-- ---------- 共用判定函式（與既有版本邏輯相同，確保存在） ----------
alter table public.profiles add column if not exists is_author boolean not null default false;
alter table public.profiles add column if not exists is_banned boolean not null default false;
alter table public.profiles add column if not exists birth_date date;
create table if not exists public.app_banned_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  banned_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);
alter table public.app_banned_users enable row level security;

create or replace function public.is_app_author(uid uuid default auth.uid())
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and exists(select 1 from public.profiles where user_id = uid and is_author);
$$;
create or replace function public.is_app_banned(uid uuid default auth.uid())
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and not public.is_app_author(uid) and (
    exists(select 1 from public.profiles where user_id = uid and is_banned)
    or exists(select 1 from public.app_banned_users where user_id = uid));
$$;
create or replace function public.is_adult_user(uid uuid default auth.uid())
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and exists(
    select 1 from public.profiles
    where user_id = uid and birth_date is not null
      and birth_date <= (current_date - interval '18 years')::date);
$$;
revoke all on function public.is_app_author(uuid) from public, anon;
revoke all on function public.is_app_banned(uuid) from public, anon;
revoke all on function public.is_adult_user(uuid) from public, anon;
grant execute on function public.is_app_author(uuid) to authenticated, service_role;
grant execute on function public.is_app_banned(uuid) to authenticated, service_role;
grant execute on function public.is_adult_user(uuid) to authenticated, service_role;

-- 作品展示可視判定：擁有者本人、公開作品、或僅好友作品的好友可看；
-- 限制級作品另外要求成年（擁有者本人除外）。章節留言的讀寫共用此判定。
create or replace function public.can_view_showcase(p_owner uuid, p_novel text, uid uuid default auth.uid())
returns boolean language sql stable security definer set search_path = public as $$
  select uid is not null and exists (
    select 1 from public.novel_showcase s
    where s.owner_id = p_owner and s.novel_id = p_novel
      and (s.owner_id = uid
        or s.visibility = 'public'
        or (s.visibility = 'friends' and exists (
          select 1 from public.friendships f
          where f.status = 'accepted'
            and ((f.requester_id = uid and f.addressee_id = s.owner_id)
              or (f.addressee_id = uid and f.requester_id = s.owner_id)))))
      and (coalesce(s.is_restricted, false) = false
        or s.owner_id = uid or public.is_adult_user(uid))
  );
$$;
revoke all on function public.can_view_showcase(uuid, text, uuid) from public, anon;
grant execute on function public.can_view_showcase(uuid, text, uuid) to authenticated, service_role;

-- ---------- 1. 追蹤作者 user_follows ----------
-- follower 追蹤 following；不能追蹤自己。追蹤關係對登入用戶可讀
-- （算追蹤者/追蹤中數量與列表；簡介內容仍由 get_profile_card 依隱私設定把關）。
create table if not exists public.user_follows (
  follower_id uuid not null references auth.users(id) on delete cascade,
  following_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (follower_id, following_id),
  check (follower_id <> following_id)
);
alter table public.user_follows enable row level security;
create index if not exists user_follows_following_idx on public.user_follows (following_id, created_at desc);
grant select, insert, delete on public.user_follows to authenticated;
drop policy if exists "follows read" on public.user_follows;
create policy "follows read" on public.user_follows
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "follows own insert" on public.user_follows;
create policy "follows own insert" on public.user_follows
  for insert to authenticated with check (auth.uid() = follower_id);
drop policy if exists "follows own delete" on public.user_follows;
create policy "follows own delete" on public.user_follows
  for delete to authenticated using (auth.uid() = follower_id);

-- ---------- 2. 訂閱作品 novel_subscriptions ----------
-- 訂閱某位作者的展示作品更新。訂閱者本人可讀寫自己的訂閱；
-- 登入用戶可讀訂閱列（顯示訂閱數；作者更新時逐一寫通知，走 notifications 表，
-- 既有 Database Webhook 會觸發 send-push 推播）。不能訂閱自己的作品。
create table if not exists public.novel_subscriptions (
  user_id uuid not null references auth.users(id) on delete cascade,
  owner_id uuid not null references auth.users(id) on delete cascade,
  novel_id text not null check (char_length(novel_id) between 1 and 100),
  title text not null default '' check (char_length(title) <= 120),
  created_at timestamptz not null default now(),
  primary key (user_id, owner_id, novel_id),
  check (user_id <> owner_id)
);
alter table public.novel_subscriptions enable row level security;
create index if not exists novel_subscriptions_owner_idx
  on public.novel_subscriptions (owner_id, novel_id);
grant select, insert, delete on public.novel_subscriptions to authenticated;
drop policy if exists "subscriptions read own or owner" on public.novel_subscriptions;
drop policy if exists "subscriptions read" on public.novel_subscriptions;
create policy "subscriptions read" on public.novel_subscriptions
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "subscriptions own insert" on public.novel_subscriptions;
create policy "subscriptions own insert" on public.novel_subscriptions
  for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "subscriptions own delete" on public.novel_subscriptions;
create policy "subscriptions own delete" on public.novel_subscriptions
  for delete to authenticated using (auth.uid() = user_id);

-- ---------- 3. 收藏書架 novel_favorites ----------
-- 收藏公開或好友作品；本人可寫自己的收藏，登入用戶可讀收藏列以顯示收藏數。
-- 作品轉私人/刪除後收藏列保留，前端查不到展示快照時顯示「已無法查看」。
create table if not exists public.novel_favorites (
  user_id uuid not null references auth.users(id) on delete cascade,
  owner_id uuid not null references auth.users(id) on delete cascade,
  novel_id text not null check (char_length(novel_id) between 1 and 100),
  title text not null default '' check (char_length(title) <= 120),
  created_at timestamptz not null default now(),
  primary key (user_id, owner_id, novel_id)
);
alter table public.novel_favorites enable row level security;
create index if not exists novel_favorites_owner_idx
  on public.novel_favorites (owner_id, novel_id);
grant select, insert, delete on public.novel_favorites to authenticated;
drop policy if exists "favorites read own or owner" on public.novel_favorites;
drop policy if exists "favorites read" on public.novel_favorites;
create policy "favorites read" on public.novel_favorites
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "favorites own insert" on public.novel_favorites;
create policy "favorites own insert" on public.novel_favorites
  for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "favorites own delete" on public.novel_favorites;
create policy "favorites own delete" on public.novel_favorites
  for delete to authenticated using (auth.uid() = user_id);

-- ---------- 4. 章節／段落留言 chapter_comments ----------
-- 對展示作品的章節留言，quote 存選取的段落引用文字（可空＝整章留言）。
-- 讀：能看該展示作品的人、留言者本人、作品擁有者、作者管理。
-- 寫：能看該作品且未被全站封鎖者；限制級作品留言區比照作品本身的年齡規則
-- （can_view_showcase 已含成年判定）。刪：留言者本人、作品擁有者、作者管理。
create table if not exists public.chapter_comments (
  id uuid primary key default gen_random_uuid(),
  owner_id uuid not null references auth.users(id) on delete cascade,
  novel_id text not null check (char_length(novel_id) between 1 and 100),
  chapter_idx int not null default 0 check (chapter_idx >= 0 and chapter_idx < 10000),
  chapter_title text not null default '' check (char_length(chapter_title) <= 120),
  quote text not null default '' check (char_length(quote) <= 500),
  body text not null check (char_length(body) between 1 and 1000),
  user_id uuid not null references auth.users(id) on delete cascade,
  author_name text not null default '' check (char_length(author_name) <= 60),
  author_avatar text not null default '',
  is_restricted boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.chapter_comments enable row level security;
create index if not exists chapter_comments_work_idx
  on public.chapter_comments (owner_id, novel_id, chapter_idx, created_at);
grant select, insert, delete on public.chapter_comments to authenticated;
drop policy if exists "chapter comments read" on public.chapter_comments;
create policy "chapter comments read" on public.chapter_comments
  for select to authenticated using (
    public.can_view_showcase(owner_id, novel_id, auth.uid())
    or auth.uid() = user_id or auth.uid() = owner_id
    or public.is_app_author(auth.uid()));
drop policy if exists "chapter comments insert" on public.chapter_comments;
create policy "chapter comments insert" on public.chapter_comments
  for insert to authenticated with check (
    auth.uid() = user_id
    and not public.is_app_banned(auth.uid())
    and public.can_view_showcase(owner_id, novel_id, auth.uid()));
drop policy if exists "chapter comments delete" on public.chapter_comments;
create policy "chapter comments delete" on public.chapter_comments
  for delete to authenticated using (
    auth.uid() = user_id or auth.uid() = owner_id
    or public.is_app_author(auth.uid()));

-- 檢舉表加欄位：可檢舉章節留言與徵文投稿（沿用既有檢舉/管理流程）。
alter table public.community_reports
  add column if not exists chapter_comment_id uuid references public.chapter_comments(id) on delete cascade;
alter table public.community_reports
  add column if not exists contest_entry_id uuid;

-- ---------- 5. 話題標籤＋圈子 ----------
-- community_posts 加 tags（#標籤陣列，最多 5 個、每個最長 30 字，前端與
-- check 雙重限制）與 circle_id（圈內文）。舊版發文不帶這兩欄，預設空陣列/空值。
alter table public.community_posts
  add column if not exists tags text[] not null default '{}';
alter table public.community_posts
  add column if not exists circle_id uuid;
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'community_posts_tags_chk') then
    alter table public.community_posts add constraint community_posts_tags_chk
      check (coalesce(array_length(tags, 1), 0) <= 5);
  end if;
end $$;
create index if not exists community_posts_tags_idx
  on public.community_posts using gin (tags);
create index if not exists community_posts_circle_idx
  on public.community_posts (circle_id, created_at desc);

-- 圈子：名稱 2–30 字、說明最長 300 字；登入用戶可讀，圈主可改/刪，作者管理可刪。
create table if not exists public.circles (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 2 and 30),
  description text not null default '' check (char_length(description) <= 300),
  owner_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
create unique index if not exists circles_name_uidx on public.circles (lower(trim(name)));
alter table public.circles enable row level security;
grant select, insert, update, delete on public.circles to authenticated;
drop policy if exists "circles read" on public.circles;
create policy "circles read" on public.circles
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "circles own insert" on public.circles;
create policy "circles own insert" on public.circles
  for insert to authenticated with check (
    auth.uid() = owner_id and not public.is_app_banned(auth.uid()));
drop policy if exists "circles owner update" on public.circles;
create policy "circles owner update" on public.circles
  for update to authenticated using (auth.uid() = owner_id)
  with check (auth.uid() = owner_id);
drop policy if exists "circles owner delete" on public.circles;
create policy "circles owner delete" on public.circles
  for delete to authenticated using (
    auth.uid() = owner_id or public.is_app_author(auth.uid()));

-- 圈子成員：登入用戶可讀（成員數），本人加入/退出，圈主可移除成員。
create table if not exists public.circle_members (
  circle_id uuid not null references public.circles(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (circle_id, user_id)
);
alter table public.circle_members enable row level security;
create index if not exists circle_members_user_idx on public.circle_members (user_id);
grant select, insert, delete on public.circle_members to authenticated;
drop policy if exists "circle members read" on public.circle_members;
create policy "circle members read" on public.circle_members
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "circle members own insert" on public.circle_members;
create policy "circle members own insert" on public.circle_members
  for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "circle members delete" on public.circle_members;
create policy "circle members delete" on public.circle_members
  for delete to authenticated using (
    auth.uid() = user_id
    or exists (select 1 from public.circles c
               where c.id = circle_members.circle_id and c.owner_id = auth.uid()));

-- 圈內發文限制：circle_id 有值時，發文者必須是圈主或成員；
-- 刪文：本人、圈主（刪圈內文）、作者管理。沿用既有 policy 名稱覆寫，
-- 其餘既有 policy（公開讀取、限制級）不動。
drop policy if exists "posts own insert" on public.community_posts;
create policy "posts own insert" on public.community_posts
  for insert to authenticated with check (
    auth.uid() = user_id
    and not public.is_app_banned(auth.uid())
    and (circle_id is null
      or exists (select 1 from public.circles c
                 where c.id = community_posts.circle_id
                   and (c.owner_id = auth.uid()
                     or exists (select 1 from public.circle_members m
                                where m.circle_id = c.id and m.user_id = auth.uid())))));
drop policy if exists "posts own delete" on public.community_posts;
create policy "posts own delete" on public.community_posts
  for delete to authenticated using (
    auth.uid() = user_id
    or public.is_app_author(auth.uid())
    or (circle_id is not null and exists (
      select 1 from public.circles c
      where c.id = community_posts.circle_id and c.owner_id = auth.uid())));

-- ---------- 6. 共寫衝刺房 sprint_rooms / sprint_members ----------
-- 房間：名稱、計時分鐘（1–180）、狀態 waiting/running/finished、開始與結束時間；
-- expires_at 預設建立後 1 天，前端列表只顯示未過期房間，避免無限累積
-- （房主/作者管理也可直接刪房）。成員只存字數，不存正文。
create table if not exists public.sprint_rooms (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 1 and 40),
  host_id uuid not null references auth.users(id) on delete cascade,
  host_name text not null default '' check (char_length(host_name) <= 60),
  minutes int not null default 25 check (minutes between 1 and 180),
  status text not null default 'waiting' check (status in ('waiting','running','finished')),
  started_at timestamptz,
  ends_at timestamptz,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '1 day')
);
alter table public.sprint_rooms enable row level security;
create index if not exists sprint_rooms_open_idx
  on public.sprint_rooms (status, expires_at desc);
grant select, insert, update, delete on public.sprint_rooms to authenticated;
drop policy if exists "sprint rooms read" on public.sprint_rooms;
create policy "sprint rooms read" on public.sprint_rooms
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "sprint rooms host insert" on public.sprint_rooms;
create policy "sprint rooms host insert" on public.sprint_rooms
  for insert to authenticated with check (auth.uid() = host_id);
drop policy if exists "sprint rooms host update" on public.sprint_rooms;
create policy "sprint rooms host update" on public.sprint_rooms
  for update to authenticated using (auth.uid() = host_id)
  with check (auth.uid() = host_id);
drop policy if exists "sprint rooms host delete" on public.sprint_rooms;
create policy "sprint rooms host delete" on public.sprint_rooms
  for delete to authenticated using (
    auth.uid() = host_id or public.is_app_author(auth.uid()));

create table if not exists public.sprint_members (
  room_id uuid not null references public.sprint_rooms(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  nickname text not null default '' check (char_length(nickname) <= 60),
  word_count int not null default 0 check (word_count >= 0 and word_count <= 1000000),
  joined_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (room_id, user_id)
);
alter table public.sprint_members enable row level security;
grant select, insert, update, delete on public.sprint_members to authenticated;
drop policy if exists "sprint members read" on public.sprint_members;
create policy "sprint members read" on public.sprint_members
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "sprint members own insert" on public.sprint_members;
create policy "sprint members own insert" on public.sprint_members
  for insert to authenticated with check (
    auth.uid() = user_id
    and exists (select 1 from public.sprint_rooms r
                where r.id = sprint_members.room_id
                  and r.status <> 'finished' and r.expires_at > now()));
drop policy if exists "sprint members own update" on public.sprint_members;
create policy "sprint members own update" on public.sprint_members
  for update to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
drop policy if exists "sprint members delete" on public.sprint_members;
create policy "sprint members delete" on public.sprint_members
  for delete to authenticated using (
    auth.uid() = user_id
    or exists (select 1 from public.sprint_rooms r
               where r.id = sprint_members.room_id and r.host_id = auth.uid()));

-- ---------- 7. 徵文活動 writing_contests / contest_entries / contest_votes ----------
-- 活動由作者管理建立（標題、說明、截止時間、優勝投稿）；所有登入用戶可看。
-- 投稿：截止前、未被全站封鎖者，標題＋內文，或附上自己作品的連結資訊；
-- 限制級投稿比照年齡規則（未成年看不到）。投票：每人對每篇一票，可取消/改投。
create table if not exists public.writing_contests (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(trim(title)) between 1 and 80),
  description text not null default '' check (char_length(description) <= 2000),
  deadline timestamptz not null,
  winner_entry_id uuid,
  created_by uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.writing_contests enable row level security;
grant select, insert, update, delete on public.writing_contests to authenticated;
drop policy if exists "contests read" on public.writing_contests;
create policy "contests read" on public.writing_contests
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "contests author insert" on public.writing_contests;
create policy "contests author insert" on public.writing_contests
  for insert to authenticated with check (
    public.is_app_author(auth.uid()) and created_by = auth.uid());
drop policy if exists "contests author update" on public.writing_contests;
create policy "contests author update" on public.writing_contests
  for update to authenticated using (public.is_app_author(auth.uid()))
  with check (public.is_app_author(auth.uid()));
drop policy if exists "contests author delete" on public.writing_contests;
create policy "contests author delete" on public.writing_contests
  for delete to authenticated using (public.is_app_author(auth.uid()));

create table if not exists public.contest_entries (
  id uuid primary key default gen_random_uuid(),
  contest_id uuid not null references public.writing_contests(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  author_name text not null default '' check (char_length(author_name) <= 60),
  author_avatar text not null default '',
  title text not null check (char_length(trim(title)) between 1 and 80),
  body text not null default '' check (char_length(body) <= 20000),
  novel_owner_id uuid,
  novel_id text check (novel_id is null or char_length(novel_id) <= 100),
  novel_title text not null default '' check (char_length(novel_title) <= 120),
  is_restricted boolean not null default false,
  created_at timestamptz not null default now()
);
alter table public.contest_entries enable row level security;
create index if not exists contest_entries_contest_idx
  on public.contest_entries (contest_id, created_at desc);
grant select, insert, delete on public.contest_entries to authenticated;
drop policy if exists "contest entries read" on public.contest_entries;
create policy "contest entries read" on public.contest_entries
  for select to authenticated using (
    coalesce(is_restricted, false) = false
    or auth.uid() = user_id
    or public.is_adult_user(auth.uid())
    or public.is_app_author(auth.uid()));
drop policy if exists "contest entries insert" on public.contest_entries;
create policy "contest entries insert" on public.contest_entries
  for insert to authenticated with check (
    auth.uid() = user_id
    and not public.is_app_banned(auth.uid())
    and exists (select 1 from public.writing_contests c
                where c.id = contest_entries.contest_id and c.deadline > now()));
drop policy if exists "contest entries delete" on public.contest_entries;
create policy "contest entries delete" on public.contest_entries
  for delete to authenticated using (
    auth.uid() = user_id or public.is_app_author(auth.uid()));

create table if not exists public.contest_votes (
  contest_id uuid not null references public.writing_contests(id) on delete cascade,
  entry_id uuid not null references public.contest_entries(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (entry_id, user_id)
);
alter table public.contest_votes enable row level security;
create index if not exists contest_votes_contest_idx
  on public.contest_votes (contest_id, entry_id);
grant select, insert, delete on public.contest_votes to authenticated;
drop policy if exists "contest votes read" on public.contest_votes;
create policy "contest votes read" on public.contest_votes
  for select to authenticated using (auth.uid() is not null);
drop policy if exists "contest votes own insert" on public.contest_votes;
create policy "contest votes own insert" on public.contest_votes
  for insert to authenticated with check (auth.uid() = user_id);
drop policy if exists "contest votes own delete" on public.contest_votes;
create policy "contest votes own delete" on public.contest_votes
  for delete to authenticated using (auth.uid() = user_id);

-- 檢舉表補上徵文投稿的外鍵（表建立後才加，避免順序問題；可重複執行）。
do $$ begin
  if not exists (select 1 from pg_constraint where conname = 'community_reports_contest_entry_fk') then
    alter table public.community_reports
      add constraint community_reports_contest_entry_fk
      foreign key (contest_entry_id) references public.contest_entries(id) on delete cascade;
  end if;
end $$;

-- ---------- 8. 個人封鎖／靜音／關鍵字過濾 ----------
-- 純個人層級：只有本人能讀寫自己的清單，對方不會收到任何通知，
-- 與作者管理的全站封鎖（profiles.is_banned / app_banned_users）完全分開。
create table if not exists public.user_blocks (
  user_id uuid not null references auth.users(id) on delete cascade,
  target_id uuid not null references auth.users(id) on delete cascade,
  kind text not null check (kind in ('block','mute')),
  created_at timestamptz not null default now(),
  primary key (user_id, target_id, kind),
  check (user_id <> target_id)
);
alter table public.user_blocks enable row level security;
grant select, insert, delete on public.user_blocks to authenticated;
drop policy if exists "user blocks own" on public.user_blocks;
create policy "user blocks own" on public.user_blocks
  for all to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create table if not exists public.user_keyword_filters (
  user_id uuid not null references auth.users(id) on delete cascade,
  keyword text not null check (char_length(trim(keyword)) between 1 and 30),
  created_at timestamptz not null default now(),
  primary key (user_id, keyword)
);
alter table public.user_keyword_filters enable row level security;
grant select, insert, delete on public.user_keyword_filters to authenticated;
drop policy if exists "keyword filters own" on public.user_keyword_filters;
create policy "keyword filters own" on public.user_keyword_filters
  for all to authenticated using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- ---------- 通知類型擴充 ----------
-- notifications 新增 ref_owner_id / ref_novel_id（作品更新、章節留言點按跳轉用），
-- 並擴充 type：follow（被追蹤）、novel_update（訂閱作品更新）、
-- chapter_comment（章節留言）、contest_winner（徵文優勝）。
-- 寫入仍走既有 notifications 表，既有 Database Webhook 會觸發 send-push 推播，
-- 不另建推播機制。舊版前端讀到新 type 只會顯示一般動態文字，不會壞。
alter table public.notifications add column if not exists ref_owner_id uuid;
alter table public.notifications add column if not exists ref_novel_id text;
alter table public.notifications drop constraint if exists notifications_type_check;
alter table public.notifications add constraint notifications_type_check
  check (type in ('comment','like','friend_request','friend_accept','mention',
                  'follow','novel_update','chapter_comment','contest_winner'));

-- 完成。提醒：執行後再把 app_config.min_version 改為 2.2.0。

-- 織界者 WorldWeaver 2.4.4 粉絲熱推排行後端（Supabase SQL Editor 執行一次，可重複執行）
-- 執行順序：先確認 GitHub Release v2.4.4 附件可下載，再執行本 SQL，
-- 最後才把 app_config.min_version 改為 2.4.4。
-- 前置：worldweaver-2.2.0-social.sql（收藏/訂閱/章節留言/封鎖）、
-- worldweaver-2.3.0-fun.sql（星星）、worldweaver-2.4.0-improve.sql 已執行。
-- 只新增一個 RPC，不改舊表；舊前端不會呼叫，不受影響。
-- 熱度 = 星星(近30天×3 + 全部×1) + 收藏(近30天×6 + 全部×3)
--      + 訂閱(近30天×8 + 全部×4) + 章節留言(近30天×4 + 全部×2)
--      + 近期更新加成（7天內 +20、30天內 +8）。
-- 只回公開作品；限制級依 is_adult_user 把關（本人除外）；
-- 排除全站封鎖作者，以及呼叫者自己封鎖/靜音的作者。
drop function if exists public.ww_hot_works(int);
create function public.ww_hot_works(p_limit int default 30)
returns table (
  owner_id uuid,
  novel_id text,
  title text,
  summary text,
  cover text,
  is_restricted boolean,
  updated_at timestamptz,
  author_name text,
  author_avatar text,
  favorite_count bigint,
  subscription_count bigint,
  star_count bigint,
  comment_count bigint,
  chapter_count int,
  heat numeric)
language plpgsql stable security definer set search_path = public as $$
declare
  uid uuid := auth.uid();
  lim int := least(greatest(coalesce(p_limit, 30), 1), 100);
begin
  if uid is null then raise exception 'not logged in'; end if;
  return query
    select s.owner_id, s.novel_id, s.title, s.summary,
           case when coalesce(s.data->>'cover','') like 'data:image/%'
                     and char_length(s.data->>'cover') <= 400000
                then s.data->>'cover' else '' end,
           coalesce(s.is_restricted, false), s.updated_at,
           coalesce(pr.nickname, ''), coalesce(pr.avatar, ''),
           coalesce(fav.cnt, 0), coalesce(sub.cnt, 0),
           coalesce(star.total, 0), coalesce(com.cnt, 0),
           case when jsonb_typeof(s.data->'chapters') = 'array'
                then jsonb_array_length(s.data->'chapters') else 0 end,
           (coalesce(star.recent,0)*3 + coalesce(star.total,0)
            + coalesce(fav.recent,0)*6 + coalesce(fav.cnt,0)*3
            + coalesce(sub.recent,0)*8 + coalesce(sub.cnt,0)*4
            + coalesce(com.recent,0)*4 + coalesce(com.cnt,0)*2
            + case when s.updated_at > now() - interval '7 days' then 20
                   when s.updated_at > now() - interval '30 days' then 8
                   else 0 end)::numeric
      from public.novel_showcase s
      left join public.profiles pr on pr.user_id = s.owner_id
      left join lateral (
        select count(*)::bigint as cnt,
               count(*) filter (where f.created_at > now() - interval '30 days')::bigint as recent
          from public.novel_favorites f
         where f.owner_id = s.owner_id and f.novel_id = s.novel_id
      ) fav on true
      left join lateral (
        select count(*)::bigint as cnt,
               count(*) filter (where n.created_at > now() - interval '30 days')::bigint as recent
          from public.novel_subscriptions n
         where n.owner_id = s.owner_id and n.novel_id = s.novel_id
      ) sub on true
      left join lateral (
        select coalesce(sum(g.amount),0)::bigint as total,
               coalesce(sum(g.amount) filter
                 (where g.created_at > now() - interval '30 days'),0)::bigint as recent
          from public.star_gifts g
         where g.to_user = s.owner_id and g.novel_id = s.novel_id
      ) star on true
      left join lateral (
        select count(*)::bigint as cnt,
               count(*) filter (where c.created_at > now() - interval '30 days')::bigint as recent
          from public.chapter_comments c
         where c.owner_id = s.owner_id and c.novel_id = s.novel_id
      ) com on true
     where s.visibility = 'public'
       and (coalesce(s.is_restricted, false) = false
            or s.owner_id = uid
            or public.is_adult_user(uid))
       and not public.is_app_banned(s.owner_id)
       and not exists (
         select 1 from public.user_blocks b
          where b.user_id = uid and b.target_id = s.owner_id)
     order by 15 desc, s.updated_at desc
     limit lim;
end $$;
revoke all on function public.ww_hot_works(int) from public, anon;
grant execute on function public.ww_hot_works(int) to authenticated;

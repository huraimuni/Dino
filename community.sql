-- 딱알 영어 탐험 · 부모님 게시판 (Supabase SQL Editor에 통째로 붙여넣고 Run)

create table if not exists public.posts (
  id bigint generated always as identity primary key,
  created_at timestamptz not null default now(),
  cat text not null check (cat in ('free','tip','brag','idea')),
  nick text not null check (char_length(nick) between 1 and 12),
  title text not null check (char_length(title) between 1 and 60),
  body text not null check (char_length(body) between 1 and 2000),
  likes int not null default 0,
  reports int not null default 0,
  comments int not null default 0
);

create table if not exists public.comments (
  id bigint generated always as identity primary key,
  post_id bigint not null references public.posts(id) on delete cascade,
  created_at timestamptz not null default now(),
  nick text not null check (char_length(nick) between 1 and 12),
  body text not null check (char_length(body) between 1 and 500),
  reports int not null default 0
);

alter table public.posts enable row level security;
alter table public.comments enable row level security;

-- 누구나 읽기(신고 3번 미만만), 누구나 쓰기(좋아요·신고 수는 0으로만). 수정·삭제는 관리자만(대시보드).
drop policy if exists "read posts" on public.posts;
create policy "read posts" on public.posts for select using (reports < 3);
drop policy if exists "write posts" on public.posts;
create policy "write posts" on public.posts for insert with check (likes = 0 and reports = 0 and comments = 0);
drop policy if exists "read comments" on public.comments;
create policy "read comments" on public.comments for select using (reports < 3);
drop policy if exists "write comments" on public.comments;
create policy "write comments" on public.comments for insert with check (reports = 0);

grant select, insert on public.posts, public.comments to anon;

-- 좋아요·신고·댓글 수는 아래 함수로만 바뀌어요
create or replace function public.like_post(pid bigint) returns void
language sql security definer set search_path = public as $$
  update posts set likes = likes + 1 where id = pid;
$$;
create or replace function public.report_post(pid bigint) returns void
language sql security definer set search_path = public as $$
  update posts set reports = reports + 1 where id = pid;
$$;
create or replace function public.report_comment(cid bigint) returns void
language sql security definer set search_path = public as $$
  update comments set reports = reports + 1 where id = cid;
$$;
create or replace function public.count_comment() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  update posts set comments = comments + 1 where id = new.post_id;
  return new;
end $$;
drop trigger if exists on_comment on public.comments;
create trigger on_comment after insert on public.comments for each row execute function public.count_comment();

revoke all on function public.like_post(bigint), public.report_post(bigint), public.report_comment(bigint) from public;
grant execute on function public.like_post(bigint), public.report_post(bigint), public.report_comment(bigint) to anon;

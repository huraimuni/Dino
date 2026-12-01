-- 알콩이 부모님 클럽 회원 DB (처음 한 번: npx wrangler d1 execute alkong-club --remote --file=schema.sql)
create table if not exists members (
  id integer primary key autoincrement,
  email text not null unique,          -- 소문자로 저장
  nick text not null,
  age text not null default '',         -- 아이 연령대(선택). 아이 이름·생일은 받지 않아요
  pw text not null,                      -- PBKDF2-SHA256 해시
  salt text not null,
  news integer not null default 0,       -- 소식 받기 동의(선택)
  src text not null default '',          -- 어디서 가입했는지 (app / site / 공유 링크 ref)
  created_at text not null,
  last_at text not null,
  fails integer not null default 0,
  lock_until integer not null default 0
);
create table if not exists sessions (
  token_hash text primary key,
  member_id integer not null,
  expires integer not null
);
create index if not exists sessions_member on sessions(member_id);

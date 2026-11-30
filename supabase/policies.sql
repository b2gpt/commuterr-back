-- Run this in the Supabase SQL editor after creating the base tables.
-- It turns the app rules into database-side security instead of trusting only React.

alter table public.profiles
  add column if not exists role text not null default 'student' check (role in ('student', 'admin')),
  add column if not exists college_locked boolean not null default false,
  add column if not exists onboarding_completed boolean not null default false;

alter table public.resources
  add column if not exists uploader_id uuid references auth.users(id) on delete set null,
  add column if not exists download_count integer not null default 0,
  add column if not exists is_public boolean not null default false;

alter table public.blogs
  add column if not exists author_id uuid references auth.users(id) on delete set null,
  add column if not exists likes_count integer not null default 0,
  add column if not exists comments_count integer not null default 0;

alter table public.discussions
  add column if not exists author_id uuid references auth.users(id) on delete set null;

alter table public.replies
  add column if not exists author_id uuid references auth.users(id) on delete set null;

create or replace function public.is_admin()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.profiles
    where id = auth.uid()
      and role = 'admin'
  );
$$;

create or replace function public.is_verified()
returns boolean
language sql
security definer
set search_path = public
as $$
  select exists (
    select 1
    from public.profiles
    where id = auth.uid()
      and (verified = true or role = 'admin')
  );
$$;

create or replace function public.current_user_college()
returns text
language sql
security definer
set search_path = public
as $$
  select college
  from public.profiles
  where id = auth.uid();
$$;

create or replace function public.increment_resource_download(resource_id uuid)
returns void
language sql
security definer
set search_path = public
as $$
  update public.resources
  set download_count = coalesce(download_count, 0) + 1
  where id = resource_id;
$$;

create or replace function public.increment_discussion_replies(target_discussion_id uuid)
returns void
language sql
security definer
set search_path = public
as $$
  update public.discussions
  set replies_count = coalesce(replies_count, 0) + 1
  where id = target_discussion_id
    and (
      is_public = true
      or public.is_admin()
      or (public.is_verified() and college = public.current_user_college())
    );
$$;

create or replace function public.sync_discussion_replies_count(target_discussion_id uuid)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  reply_total integer;
begin
  select count(*) into reply_total
  from public.replies
  where discussion_id = target_discussion_id;

  update public.discussions
  set replies_count = reply_total
  where id = target_discussion_id;

  return reply_total;
end;
$$;

grant execute on function public.is_admin() to anon, authenticated;
grant execute on function public.is_verified() to anon, authenticated;
grant execute on function public.current_user_college() to anon, authenticated;
grant execute on function public.increment_resource_download(uuid) to anon, authenticated;
grant execute on function public.increment_discussion_replies(uuid) to anon, authenticated;
grant execute on function public.sync_discussion_replies_count(uuid) to anon, authenticated;

alter table public.profiles enable row level security;
alter table public.resources enable row level security;
alter table public.blogs enable row level security;
alter table public.discussions enable row level security;
alter table public.replies enable row level security;

drop policy if exists profiles_select_own_or_admin on public.profiles;
drop policy if exists profiles_select_all on public.profiles;
drop policy if exists profiles_insert_own on public.profiles;
drop policy if exists profiles_update_own on public.profiles;
drop policy if exists profiles_admin_update on public.profiles;

create policy profiles_select_all on public.profiles
  for select using (true);
create policy profiles_insert_own on public.profiles
  for insert with check (id = auth.uid() and verified = false and role = 'student');
create policy profiles_update_own on public.profiles
  for update using (id = auth.uid())
  with check (
    id = auth.uid()
    and role = 'student'
    and (
      public.is_admin()
      or college_locked = true
      or exists (
        select 1 from public.profiles old_profile
        where old_profile.id = auth.uid()
          and old_profile.college_locked = false
      )
    )
  );
create policy profiles_admin_update on public.profiles
  for update using (public.is_admin()) with check (public.is_admin());

create or replace function public.prevent_locked_college_change()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if old.college_locked = true
     and coalesce(old.college, '') <> coalesce(new.college, '')
     and not public.is_admin()
  then
    raise exception 'College is locked and cannot be changed';
  end if;
  return new;
end;
$$;

drop trigger if exists prevent_locked_college_change_trigger on public.profiles;
create trigger prevent_locked_college_change_trigger
  before update on public.profiles
  for each row
  execute function public.prevent_locked_college_change();

drop policy if exists resources_select_all on public.resources;
drop policy if exists resources_insert_verified on public.resources;
drop policy if exists resources_admin_update on public.resources;
drop policy if exists resources_admin_delete on public.resources;
create policy resources_select_all on public.resources
  for select using (
    is_public = true
    or public.is_admin()
    or college = public.current_user_college()
  );
create policy resources_insert_verified on public.resources
  for insert with check (
    public.is_verified()
    and uploader_id = auth.uid()
    and college = public.current_user_college()
  );
create policy resources_admin_update on public.resources
  for update using (public.is_admin()) with check (public.is_admin());
create policy resources_admin_delete on public.resources
  for delete using (public.is_admin());

drop policy if exists blogs_select_allowed on public.blogs;
drop policy if exists blogs_insert_verified on public.blogs;
drop policy if exists blogs_author_or_admin_update on public.blogs;
drop policy if exists blogs_author_or_admin_delete on public.blogs;
create policy blogs_select_allowed on public.blogs
  for select using (
    is_public = true
    or public.is_admin()
    or (public.is_verified() and college = public.current_user_college())
  );
create policy blogs_insert_verified on public.blogs
  for insert with check (
    public.is_verified()
    and author_id = auth.uid()
    and college = public.current_user_college()
  );
create policy blogs_author_or_admin_update on public.blogs
  for update using (author_id = auth.uid() or public.is_admin())
  with check (author_id = auth.uid() or public.is_admin());
create policy blogs_author_or_admin_delete on public.blogs
  for delete using (author_id = auth.uid() or public.is_admin());

drop policy if exists discussions_select_allowed on public.discussions;
drop policy if exists discussions_insert_verified on public.discussions;
drop policy if exists discussions_author_or_admin_update on public.discussions;
drop policy if exists discussions_author_or_admin_delete on public.discussions;
create policy discussions_select_allowed on public.discussions
  for select using (
    is_public = true
    or public.is_admin()
    or (public.is_verified() and college = public.current_user_college())
  );
create policy discussions_insert_verified on public.discussions
  for insert with check (
    public.is_verified()
    and author_id = auth.uid()
    and college = public.current_user_college()
  );
create policy discussions_author_or_admin_update on public.discussions
  for update using (author_id = auth.uid() or public.is_admin())
  with check (author_id = auth.uid() or public.is_admin());
create policy discussions_author_or_admin_delete on public.discussions
  for delete using (author_id = auth.uid() or public.is_admin());

drop policy if exists replies_select_allowed on public.replies;
drop policy if exists replies_insert_verified on public.replies;
drop policy if exists replies_author_or_admin_delete on public.replies;
create policy replies_select_allowed on public.replies
  for select using (
    public.is_admin()
    or exists (
      select 1
      from public.discussions d
      where d.id = discussion_id
        and (
          d.is_public = true
          or (public.is_verified() and d.college = public.current_user_college())
        )
    )
  );
create policy replies_insert_verified on public.replies
  for insert with check (
    public.is_verified()
    and author_id = auth.uid()
    and college = public.current_user_college()
    and exists (
      select 1
      from public.discussions d
      where d.id = discussion_id
        and (
          d.is_public = true
          or d.college = public.current_user_college()
        )
    )
  );
create policy replies_author_or_admin_delete on public.replies
  for delete using (author_id = auth.uid() or public.is_admin());

-- Make your own account an admin after signup. Replace the email first.
-- update public.profiles
-- set role = 'admin', verified = true
-- where id = (select id from auth.users where email = 'you@example.com');

-- Existing migration fix requested by product: AKTU resources belong to MPDREC.
update public.resources
set college = 'MPDREC Gonda'
where college = 'AKTU';

-- ── COLLEGE FOLLOWS SECURITY POLICIES ───────────────────────────────────────
alter table public.college_follows enable row level security;

drop policy if exists college_follows_select_all on public.college_follows;
create policy college_follows_select_all on public.college_follows
  for select using (true);

drop policy if exists college_follows_insert_own on public.college_follows;
create policy college_follows_insert_own on public.college_follows
  for insert with check (auth.uid() = follower_id);

drop policy if exists college_follows_delete_own on public.college_follows;
create policy college_follows_delete_own on public.college_follows
  for delete using (auth.uid() = follower_id);

-- Anonymous college confession rooms.
create table if not exists public.anonymous_confessions (
  id uuid primary key default gen_random_uuid(),
  college text not null,
  mood text not null default 'General',
  content text not null check (char_length(content) between 8 and 500),
  author_id uuid references auth.users(id) on delete set null,
  reactions_count integer not null default 0,
  created_at timestamptz not null default now()
);

alter table public.anonymous_confessions enable row level security;

drop policy if exists anonymous_confessions_select_allowed on public.anonymous_confessions;
drop policy if exists anonymous_confessions_insert_verified on public.anonymous_confessions;
drop policy if exists anonymous_confessions_update_reactions on public.anonymous_confessions;
drop policy if exists anonymous_confessions_admin_delete on public.anonymous_confessions;

create policy anonymous_confessions_select_allowed on public.anonymous_confessions
  for select using (
    public.is_admin()
    or college = public.current_user_college()
  );

create policy anonymous_confessions_insert_verified on public.anonymous_confessions
  for insert with check (
    public.is_verified()
    and author_id = auth.uid()
    and college = public.current_user_college()
  );

create policy anonymous_confessions_update_reactions on public.anonymous_confessions
  for update using (auth.uid() is not null)
  with check (auth.uid() is not null);

create policy anonymous_confessions_admin_delete on public.anonymous_confessions
  for delete using (public.is_admin());

create table if not exists public.anonymous_confession_reactions (
  confession_id uuid not null references public.anonymous_confessions(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (confession_id, user_id)
);

alter table public.anonymous_confession_reactions enable row level security;

drop policy if exists anonymous_confession_reactions_select_own on public.anonymous_confession_reactions;
drop policy if exists anonymous_confession_reactions_insert_own on public.anonymous_confession_reactions;
drop policy if exists anonymous_confession_reactions_delete_own on public.anonymous_confession_reactions;

create policy anonymous_confession_reactions_select_own on public.anonymous_confession_reactions
  for select using (user_id = auth.uid() or public.is_admin());
create policy anonymous_confession_reactions_insert_own on public.anonymous_confession_reactions
  for insert with check (user_id = auth.uid());
create policy anonymous_confession_reactions_delete_own on public.anonymous_confession_reactions
  for delete using (user_id = auth.uid());

create table if not exists public.blog_likes (
  blog_id uuid not null references public.blogs(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (blog_id, user_id)
);

create table if not exists public.blog_comments (
  id uuid primary key default gen_random_uuid(),
  blog_id uuid not null references public.blogs(id) on delete cascade,
  content text not null check (char_length(content) between 1 and 2000),
  author_id uuid references auth.users(id) on delete set null,
  author_name text,
  college text,
  created_at timestamptz not null default now()
);

alter table public.blog_likes enable row level security;
alter table public.blog_comments enable row level security;

drop policy if exists blog_likes_select_all on public.blog_likes;
drop policy if exists blog_likes_insert_own on public.blog_likes;
drop policy if exists blog_likes_delete_own on public.blog_likes;
drop policy if exists blog_comments_select_allowed on public.blog_comments;
drop policy if exists blog_comments_insert_verified on public.blog_comments;
drop policy if exists blog_comments_author_or_admin_delete on public.blog_comments;

create policy blog_likes_select_all on public.blog_likes for select using (true);
create policy blog_likes_insert_own on public.blog_likes for insert with check (user_id = auth.uid());
create policy blog_likes_delete_own on public.blog_likes for delete using (user_id = auth.uid());

create policy blog_comments_select_allowed on public.blog_comments
  for select using (
    public.is_admin()
    or exists (
      select 1 from public.blogs b
      where b.id = blog_id
        and (b.is_public = true or b.college = public.current_user_college())
    )
  );
create policy blog_comments_insert_verified on public.blog_comments
  for insert with check (
    public.is_verified()
    and author_id = auth.uid()
    and college = public.current_user_college()
  );
create policy blog_comments_author_or_admin_delete on public.blog_comments
  for delete using (author_id = auth.uid() or public.is_admin());

create table if not exists public.townhall_posts (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  content text not null,
  track text not null default 'Projects',
  author_id uuid references auth.users(id) on delete set null,
  author_name text,
  college text,
  comments_count integer not null default 0,
  created_at timestamptz not null default now()
);

create table if not exists public.townhall_comments (
  id uuid primary key default gen_random_uuid(),
  post_id uuid not null references public.townhall_posts(id) on delete cascade,
  content text not null,
  author_id uuid references auth.users(id) on delete set null,
  author_name text,
  college text,
  created_at timestamptz not null default now()
);

alter table public.townhall_posts enable row level security;
alter table public.townhall_comments enable row level security;

drop policy if exists townhall_posts_select_all on public.townhall_posts;
drop policy if exists townhall_posts_insert_verified on public.townhall_posts;
drop policy if exists townhall_posts_author_or_admin_delete on public.townhall_posts;
drop policy if exists townhall_comments_select_all on public.townhall_comments;
drop policy if exists townhall_comments_insert_verified on public.townhall_comments;
drop policy if exists townhall_comments_author_or_admin_delete on public.townhall_comments;

create policy townhall_posts_select_all on public.townhall_posts for select using (true);
create policy townhall_posts_insert_verified on public.townhall_posts
  for insert with check (public.is_verified() and author_id = auth.uid() and college = public.current_user_college());
create policy townhall_posts_author_or_admin_delete on public.townhall_posts
  for delete using (author_id = auth.uid() or public.is_admin());

create policy townhall_comments_select_all on public.townhall_comments for select using (true);
create policy townhall_comments_insert_verified on public.townhall_comments
  for insert with check (auth.uid() is not null and author_id = auth.uid());
create policy townhall_comments_author_or_admin_delete on public.townhall_comments
  for delete using (author_id = auth.uid() or public.is_admin());

create or replace function public.sync_townhall_comments_count(target_post_id uuid)
returns integer
language plpgsql
security definer
set search_path = public
as $$
declare
  comment_total integer;
begin
  select count(*) into comment_total
  from public.townhall_comments
  where post_id = target_post_id;

  update public.townhall_posts
  set comments_count = comment_total
  where id = target_post_id;

  return comment_total;
end;
$$;

grant execute on function public.sync_townhall_comments_count(uuid) to authenticated;

insert into public.townhall_posts (title, content, track, author_id, author_name, college, comments_count, created_at)
select
  regexp_replace(title, '^\[TOWNHALL\]\s*', ''),
  regexp_replace(content, E'\\n\\n#[A-Za-z0-9_/+-]+\\s*$', ''),
  'Projects',
  author_id,
  author_name,
  college,
  coalesce(replies_count, 0),
  created_at
from public.discussions d
where d.title like '[TOWNHALL]%'
  and not exists (
    select 1
    from public.townhall_posts t
    where t.title = regexp_replace(d.title, '^\[TOWNHALL\]\s*', '')
      and t.author_id is not distinct from d.author_id
      and t.created_at = d.created_at
  );

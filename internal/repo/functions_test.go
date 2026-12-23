package repo

import "testing"

func TestSupabaseFunctions(t *testing.T) {
	sql := `-- create function public.commented() returns int security definer as $$ select 1; $$;
create or replace function public.delete_everything(id int)
returns void language plpgsql security definer as $$
begin delete from orders; end; $$;

create function options_last() returns int as $body$ select 1; $body$ language sql SECURITY DEFINER;
create function public.invoker() returns int language sql as $$ select 1; $$;
create function public.on_signup() returns trigger language plpgsql security definer as $$ begin return new; end; $$;
create function public.mine() returns int language sql security definer as $$ select 1 where auth.uid() is not null; $$;
create function private.hidden() returns int language sql security definer as $$ select 1; $$;
create function public.locked(a int) returns int language sql security definer as $$ select 1; $$;
revoke execute on function public.locked(int) from public, anon;
create function public.fixed_later() returns int language sql security definer as $$ select 1; $$;
`
	files := []File{
		{Rel: "supabase/migrations/1.sql", Body: sql},
		{Rel: "supabase/migrations/2.sql", Body: "create or replace function fixed_later() returns int language sql security invoker as $$ select 1; $$;\n"},
	}
	got := map[string]int{}
	for _, f := range supabaseFunctions(files) {
		got[f.Title] = f.Line
	}
	want := map[string]int{
		`Function "delete_everything" bypasses RLS and anyone may be able to call it`: 2,
		`Function "options_last" bypasses RLS and anyone may be able to call it`:      6,
	}
	if len(got) != len(want) {
		t.Errorf("got %v", got)
	}
	for k, line := range want {
		if got[k] != line {
			t.Errorf("%s: line %d, want %d", k, got[k], line)
		}
	}

	files = append(files, File{Rel: "supabase/migrations/3.sql",
		Body: "alter default privileges in schema public revoke execute on functions from public, anon;\n"})
	if fs := supabaseFunctions(files); len(fs) != 0 {
		t.Errorf("schema-wide revoke not honored: %+v", fs)
	}
}

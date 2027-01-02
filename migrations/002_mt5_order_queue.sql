begin;

set local lock_timeout = '5s';

do $migration$
declare
    original_check text;
begin
    select pg_get_expr(conbin, conrelid)
      into strict original_check
      from pg_constraint
     where conrelid = 'public.member_trades'::regclass
       and conname = 'member_trades_status_check'
       and contype = 'c';

    if position(quote_literal('pending_open') in original_check) = 0
       or position(quote_literal('closing') in original_check) = 0 then
        alter table public.member_trades drop constraint member_trades_status_check;
        execute format(
            'alter table public.member_trades add constraint member_trades_status_check check ((%s) or status in (%L, %L))',
            original_check, 'pending_open', 'closing'
        );
    end if;

    select pg_get_expr(conbin, conrelid)
      into strict original_check
      from pg_constraint
     where conrelid = 'public.member_trades'::regclass
       and conname = 'member_trades_direction_check'
       and contype = 'c';

    if position(quote_literal('BUY') in original_check) = 0
       or position(quote_literal('SELL') in original_check) = 0 then
        alter table public.member_trades drop constraint member_trades_direction_check;
        execute format(
            'alter table public.member_trades add constraint member_trades_direction_check check ((%s) or direction in (%L, %L))',
            original_check, 'BUY', 'SELL'
        );
    end if;
end;
$migration$;

commit;

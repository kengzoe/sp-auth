begin;

set local lock_timeout = '5s';

alter table public.sp_members
    add column if not exists mt5_positions_per_signal smallint not null default 1
        check (mt5_positions_per_signal between 1 and 12),
    add column if not exists mt5_profit_target numeric(12,2)
        check (mt5_profit_target > 0),
    add column if not exists mt5_hedging boolean;

alter table public.member_trades
    add column if not exists mt5_batch_key text,
    add column if not exists mt5_batch_slot smallint not null default 1
        check (mt5_batch_slot between 1 and 12),
    add column if not exists mt5_sl_pnl numeric(16,4),
    add column if not exists mt5_tp_pnl numeric(16,4);

-- Retain the existing active-position uniqueness predicate for each position slot.
do $migration$
declare
    old_index record;
begin
    for old_index in
        select i.indexrelid::regclass as name, pg_get_expr(i.indpred, i.indrelid) as predicate
          from pg_index i
         where i.indrelid = 'public.member_trades'::regclass
           and i.indisunique and i.indnkeyatts = 2
           and i.indpred is not null
           and (
               select array_agg(a.attname::text order by a.attname::text)
               from pg_attribute a
               where a.attrelid = i.indrelid and a.attnum in (i.indkey[0], i.indkey[1])
           ) = array['member_id','symbol']
    loop
        execute format(
            'create unique index %I on public.member_trades (member_id, symbol, mt5_batch_slot) where %s',
            'mt5_active_slot_' || old_index.name::oid::text,
            old_index.predicate
        );
        execute format('drop index %s', old_index.name);
    end loop;
end;
$migration$;

create unique index if not exists member_trades_mt5_batch_once
    on public.member_trades (member_id, mt5_batch_key, mt5_batch_slot)
    where mt5_batch_key is not null;

create or replace function public.sp_queue_mt5_orders(p_rows jsonb, p_max_open integer)
returns setof public.member_trades
language plpgsql set search_path = ''
as $queue$
declare
    first_order public.member_trades;
    seat public.sp_members;
    order_count integer;
begin
    order_count := jsonb_array_length(p_rows);
    if order_count is null or order_count not between 1 and 12
       or p_max_open is null or p_max_open not between 1 and 12 then
        raise exception 'Invalid MT5 order batch' using errcode = '22023';
    end if;
    first_order := jsonb_populate_record(null::public.member_trades, p_rows->0);
    select m.* into seat from public.sp_members m where m.user_id = first_order.member_id for update;
    if not found or seat.mt5_execution_mode is distinct from 'managed_mt5'
       or seat.mt5_account_type is distinct from first_order.account_type
       or (first_order.execution_mode = 'managed_mt5' and seat.is_active is not true)
       or (order_count > 1 and (seat.mt5_hedging is not true or first_order.mt5_batch_key is null)) then
        return;
    end if;
    if first_order.mt5_batch_key is not null then
        return query select t.* from public.member_trades t
             where t.member_id = first_order.member_id and t.mt5_batch_key = first_order.mt5_batch_key
             order by t.mt5_batch_slot;
        if found then return; end if;
    end if;
    if exists (
        select 1 from public.member_trades t where t.member_id = first_order.member_id
           and t.symbol = first_order.symbol and t.status in ('pending_open','open','closing')
    ) or order_count + (
        select count(*) from public.member_trades t where t.member_id = first_order.member_id
           and t.status in ('pending_open','open','closing')
    ) > least(p_max_open, coalesce(seat.max_positions, 2)) then
        return;
    end if;
    if exists (
        select 1 from jsonb_populate_recordset(null::public.member_trades, p_rows) r
         where r.member_id is distinct from first_order.member_id
            or r.symbol is distinct from first_order.symbol
            or r.account_type is distinct from first_order.account_type
            or r.direction is distinct from first_order.direction
            or r.mt5_batch_key is distinct from first_order.mt5_batch_key
            or r.execution_mode is distinct from first_order.execution_mode
            or r.execution_mode is null or r.execution_mode not in ('managed_mt5','manual_mt5')
            or r.status is distinct from 'pending_open'
            or r.mt5_batch_slot is null or r.mt5_batch_slot not between 1 and order_count
    ) or (select count(distinct r.mt5_batch_slot)
          from jsonb_populate_recordset(null::public.member_trades, p_rows) r) <> order_count then
        raise exception 'Invalid MT5 order rows' using errcode = '22023';
    end if;
    return query
        insert into public.member_trades (
            member_id, symbol, account_type, direction, status, execution_mode, contract_id,
            stake, lots, contract_size, usd_per_pt, grade, tier_label, fib_score, stop_atr_mult,
            entry_price, sl_price, tp_price, atr_at_entry, floating_pnl, mt5_batch_key, mt5_batch_slot
        )
        select r.member_id, r.symbol, r.account_type, r.direction, r.status, r.execution_mode, r.contract_id,
               r.stake, r.lots, r.contract_size, r.usd_per_pt, r.grade, r.tier_label, r.fib_score, r.stop_atr_mult,
               r.entry_price, r.sl_price, r.tp_price, r.atr_at_entry, r.floating_pnl, r.mt5_batch_key, r.mt5_batch_slot
          from jsonb_populate_recordset(null::public.member_trades, p_rows) r
         order by r.mt5_batch_slot
        returning *;
end;
$queue$;

revoke all on function public.sp_queue_mt5_orders(jsonb, integer) from public, anon, authenticated;
grant execute on function public.sp_queue_mt5_orders(jsonb, integer) to service_role;
notify pgrst, 'reload schema';

commit;

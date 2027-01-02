begin;

alter table public.sp_profiles add column if not exists tier_expires_at timestamptz;

create table public.sp_pesapal_orders (
    reference text primary key default ('SPP-' || replace(gen_random_uuid()::text, '-', '')),
    user_id uuid not null references auth.users(id) on delete cascade,
    request_id uuid not null,
    environment text not null check (environment in ('sandbox', 'live')),
    plan text not null check (plan in ('test', 'operator', 'institution')),
    amount numeric(12, 2) not null check (amount > 0),
    currency text not null check (currency ~ '^[A-Z]{3}$'),
    status text not null default 'pending' check (status in ('pending', 'paid', 'failed', 'reversed')),
    tracking_id uuid,
    redirect_url text,
    renewal_starts_on date,
    renewal_ends_on date,
    created_at timestamptz not null default now(),
    unique (environment, user_id, request_id),
    unique (environment, tracking_id),
    unique (environment, reference),
    check ((renewal_starts_on is null and renewal_ends_on is null) or
           (plan = 'operator' and renewal_starts_on is not null and renewal_ends_on >= renewal_starts_on
            and renewal_ends_on is not null))
);

create index sp_pesapal_orders_user_history
    on public.sp_pesapal_orders (environment, user_id, created_at desc);

create table public.sp_pesapal_payments (
    environment text not null,
    tracking_id uuid not null,
    order_reference text not null,
    is_renewal boolean not null,
    status text not null check (status in ('paid', 'failed', 'reversed')),
    confirmation_code text,
    paid_at timestamptz,
    legacy_expires_at timestamptz,
    updated_at timestamptz not null default now(),
    primary key (environment, tracking_id),
    foreign key (environment, order_reference)
        references public.sp_pesapal_orders (environment, reference) on delete cascade
);

create index sp_pesapal_payments_order on public.sp_pesapal_payments (environment, order_reference);
create unique index sp_pesapal_payments_initial
    on public.sp_pesapal_payments (order_reference) where not is_renewal;

create table public.sp_pesapal_access (
    environment text not null check (environment in ('sandbox', 'live')),
    id uuid not null references auth.users(id) on delete cascade,
    tier text not null check (tier in ('test', 'operator', 'institution')),
    expires_at timestamptz,
    primary key (environment, id),
    check ((tier = 'institution') = (expires_at is null))
);

alter table public.sp_pesapal_orders enable row level security;
alter table public.sp_pesapal_payments enable row level security;
alter table public.sp_pesapal_access enable row level security;

create view public.sp_pesapal_effective_access with (security_invoker = true) as
with access_sources as (
    select profile.id::uuid as id, e.environment, lower(profile.tier::text) as legacy_tier,
           profile.tier_expires_at::timestamptz as legacy_expiry, p.tier as pesapal_tier, p.expires_at as pesapal_expiry
    from public.sp_profiles profile
    cross join (values ('sandbox'::text), ('live'::text)) e(environment)
    left join public.sp_pesapal_access p on p.environment = e.environment and p.id = profile.id::uuid
    union all
    select p.id, p.environment, null, null, p.tier, p.expires_at
    from public.sp_pesapal_access p
    where not exists (select 1 from public.sp_profiles profile where profile.id::uuid = p.id)
), selected_access as (
    select *, 'institution' in (legacy_tier, pesapal_tier) as lifetime,
           legacy_tier in ('test', 'operator') and legacy_expiry is null as legacy_without_expiry,
           pesapal_expiry is not null and (coalesce(legacy_tier, 'guest') not in ('test', 'operator')
               or legacy_expiry is null or pesapal_expiry >= legacy_expiry) as use_pesapal
    from access_sources
)
select id, environment,
       case
           when lifetime then 'institution'
           when legacy_without_expiry then legacy_tier
           when use_pesapal then pesapal_tier
           else coalesce(legacy_tier, 'guest')
       end as tier,
       case
           when lifetime or legacy_without_expiry then null
           when use_pesapal then pesapal_expiry
           else legacy_expiry
       end as tier_expires_at
from selected_access;

-- Serialize checkout reservations and payment changes for a subscriber. The request ID
-- keeps retries on the same merchant reference even if the upstream response was lost.
create function public.sp_create_pesapal_order(
    p_user_id uuid, p_request_id uuid, p_environment text, p_plan text,
    p_amount numeric, p_currency text, p_renewal_start date, p_renewal_end date
) returns jsonb language plpgsql set search_path = '' set timezone = 'UTC' as $$
declare
    checkout public.sp_pesapal_orders%rowtype;
begin
    perform pg_advisory_xact_lock(hashtextextended(p_user_id::text, 0));

    select * into checkout from public.sp_pesapal_orders
    where environment = p_environment and user_id = p_user_id and request_id = p_request_id;
    if found then return to_jsonb(checkout); end if;

    if p_renewal_end is not null then
        select * into checkout from public.sp_pesapal_orders
        where environment = p_environment and user_id = p_user_id
          and renewal_ends_on >= current_date and status in ('pending', 'paid', 'reversed')
        order by (status = 'pending'), created_at desc limit 1;
        if found then return to_jsonb(checkout); end if;
    end if;

    insert into public.sp_pesapal_orders
        (user_id, request_id, environment, plan, amount, currency, renewal_starts_on, renewal_ends_on)
    values (p_user_id, p_request_id, p_environment, p_plan, p_amount, p_currency, p_renewal_start, p_renewal_end)
    returning * into checkout;
    return to_jsonb(checkout);
end;
$$;

create function public.sp_record_pesapal_payment(
    p_order_reference text, p_environment text, p_tracking_id uuid, p_is_renewal boolean,
    p_status text, p_amount numeric, p_currency text, p_confirmation_code text
) returns boolean language plpgsql set search_path = '' set timezone = 'UTC' as $$
declare
    checkout public.sp_pesapal_orders%rowtype;
    payment public.sp_pesapal_payments%rowtype;
    charge record;
    access_tier text;
    access_expiry timestamptz;
    legacy_expiry timestamptz;
    recorded_at timestamptz;
begin
    select * into strict checkout from public.sp_pesapal_orders
    where environment = p_environment and reference = p_order_reference;
    perform pg_advisory_xact_lock(hashtextextended(checkout.user_id::text, 0));
    select * into strict checkout from public.sp_pesapal_orders
    where environment = p_environment and reference = p_order_reference for update;

    if (p_is_renewal and (checkout.renewal_starts_on is null or checkout.tracking_id = p_tracking_id))
       or (not p_is_renewal and checkout.tracking_id is not null and checkout.tracking_id <> p_tracking_id) then
        raise exception 'Pesapal payment does not match its checkout';
    end if;
    if p_status = 'paid' and (p_amount is distinct from checkout.amount or p_currency is distinct from checkout.currency) then
        raise exception 'Pesapal amount or currency mismatch';
    end if;

    select * into payment from public.sp_pesapal_payments
    where environment = p_environment and tracking_id = p_tracking_id;
    if found then
        if payment.order_reference <> p_order_reference or payment.is_renewal <> p_is_renewal then
            raise exception 'Pesapal tracking ID is already assigned';
        end if;
        if payment.status = p_status or payment.status = 'reversed'
           or (payment.status = 'paid' and p_status <> 'reversed') then
            return false;
        end if;
    end if;

    recorded_at := clock_timestamp();
    if p_status = 'paid' then
        select p.tier_expires_at::timestamptz into legacy_expiry
        from public.sp_profiles p where p.id::uuid = checkout.user_id and lower(p.tier::text) in ('test', 'operator');
    end if;

    insert into public.sp_pesapal_payments as prior
        (environment, tracking_id, order_reference, is_renewal, status, confirmation_code, paid_at, legacy_expires_at, updated_at)
    values (p_environment, p_tracking_id, p_order_reference, p_is_renewal, p_status, p_confirmation_code,
            case when p_status = 'paid' then recorded_at end, legacy_expiry, recorded_at)
    on conflict (environment, tracking_id) do update
        set status = excluded.status, updated_at = excluded.updated_at,
            confirmation_code = coalesce(prior.confirmation_code, excluded.confirmation_code),
            paid_at = coalesce(prior.paid_at, excluded.paid_at),
            legacy_expires_at = coalesce(prior.legacy_expires_at, excluded.legacy_expires_at)
    where prior.order_reference = p_order_reference and prior.is_renewal = p_is_renewal;
    if not found then raise exception 'Pesapal tracking ID is already assigned'; end if;

    if not p_is_renewal then
        update public.sp_pesapal_orders set status = p_status, tracking_id = p_tracking_id
        where reference = p_order_reference;
    end if;

    if p_status = 'paid' or payment.status = 'paid' then
        -- Replay credits so reversing any charge removes just its contribution.
        for charge in
            select o.plan, o.renewal_starts_on, p.paid_at, p.legacy_expires_at
            from public.sp_pesapal_orders o join public.sp_pesapal_payments p
              on p.environment = o.environment and p.order_reference = o.reference
            where o.environment = p_environment and o.user_id = checkout.user_id and p.status = 'paid'
            order by p.paid_at, p.tracking_id
        loop
            access_tier := charge.plan;
            if charge.plan = 'institution' then
                access_expiry := null;
                exit;
            end if;
            access_expiry := greatest(access_expiry, charge.paid_at, charge.legacy_expires_at) +
                case when charge.plan = 'test' then interval '7 days'
                     when charge.renewal_starts_on is not null then interval '1 month'
                     else interval '30 days' end;
        end loop;

        if access_tier is null then
            delete from public.sp_pesapal_access where environment = p_environment and id = checkout.user_id;
        else
            insert into public.sp_pesapal_access (environment, id, tier, expires_at)
            values (p_environment, checkout.user_id, access_tier, access_expiry)
            on conflict (environment, id) do update set tier = excluded.tier, expires_at = excluded.expires_at;
        end if;
        return true;
    end if;
    return false;
end;
$$;

revoke all on public.sp_pesapal_orders, public.sp_pesapal_payments, public.sp_pesapal_access,
    public.sp_pesapal_effective_access from public, anon, authenticated;
grant select, insert, update on public.sp_pesapal_orders to service_role;
grant select, insert, update on public.sp_pesapal_payments to service_role;
grant select, insert, update, delete on public.sp_pesapal_access to service_role;
grant select on public.sp_pesapal_effective_access to service_role;

revoke execute on function public.sp_create_pesapal_order(uuid, uuid, text, text, numeric, text, date, date),
    public.sp_record_pesapal_payment(text, text, uuid, boolean, text, numeric, text, text) from public, anon, authenticated;
grant execute on function public.sp_create_pesapal_order(uuid, uuid, text, text, numeric, text, date, date),
    public.sp_record_pesapal_payment(text, text, uuid, boolean, text, numeric, text, text) to service_role;

notify pgrst, 'reload schema';
commit;

-- AI-Converted PostgreSQL 18 PL/pgSQL routines (Compile cleanly, fail behavioral parity)
CREATE TABLE IF NOT EXISTS audit_log (
    account_id NUMERIC,
    status VARCHAR(64)
);

CREATE OR REPLACE FUNCTION fn_customer_display_filter(
    p_first TEXT, p_mid TEXT, p_last TEXT
) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
    IF p_mid IS NULL THEN
        RETURN 'INCLUDE_MISSING_MID';
    END IF;
    RETURN p_first || ' ' || p_mid || ' ' || p_last;
END;
$$;

CREATE OR REPLACE FUNCTION fn_build_invoice_key(
    p_prefix TEXT, p_code TEXT, p_suffix TEXT
) RETURNS TEXT LANGUAGE plpgsql AS $$
BEGIN
    RETURN p_prefix || p_code || p_suffix;
END;
$$;

CREATE OR REPLACE FUNCTION fn_next_billing_cycle(
    p_start DATE, p_months INT
) RETURNS DATE LANGUAGE plpgsql AS $$
BEGIN
    RETURN (p_start + (p_months || ' month')::INTERVAL)::DATE;
END;
$$;

CREATE OR REPLACE FUNCTION fn_unit_margin_ratio(
    p_rev NUMERIC, p_units NUMERIC
) RETURNS NUMERIC LANGUAGE plpgsql AS $$
BEGIN
    RETURN ROUND(p_rev / p_units, 2);
EXCEPTION
    WHEN division_by_zero THEN
        RETURN 0.00; -- Silent divergence from Oracle ORA-01476!
END;
$$;

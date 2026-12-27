-- Oracle 23ai Free reference PL/SQL routines (Source of Truth)
CREATE TABLE audit_log (
    account_id NUMBER,
    status VARCHAR2(64)
);

CREATE OR REPLACE FUNCTION fn_customer_display_filter(
    p_first VARCHAR2, p_mid VARCHAR2, p_last VARCHAR2
) RETURN VARCHAR2 AS
BEGIN
    IF p_mid IS NULL THEN
        RETURN 'INCLUDE_MISSING_MID';
    END IF;
    RETURN p_first || ' ' || p_mid || ' ' || p_last;
END;
/

CREATE OR REPLACE FUNCTION fn_build_invoice_key(
    p_prefix VARCHAR2, p_code VARCHAR2, p_suffix VARCHAR2
) RETURN VARCHAR2 AS
BEGIN
    RETURN p_prefix || p_code || p_suffix;
END;
/

CREATE OR REPLACE FUNCTION fn_next_billing_cycle(
    p_start DATE, p_months NUMBER
) RETURN DATE AS
BEGIN
    RETURN ADD_MONTHS(p_start, p_months);
END;
/

CREATE OR REPLACE FUNCTION fn_unit_margin_ratio(
    p_rev NUMBER, p_units NUMBER
) RETURN NUMBER AS
BEGIN
    RETURN ROUND(p_rev / p_units, 2);
END;
/

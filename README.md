# ParityGate v0.2

**Your `ora2pg` / AI-converted PL/pgSQL compiled cleanly and passed unit tests. It still silently dropped a \$9,000 ledger posting.**

**ParityGate** is an open-source, self-hosted (zero-PII-egress) **Behavioral Equivalence, Row-Delta Diff & Mutation-Coverage Engine** for Oracle PL/SQL → PostgreSQL 18 migrations.

### What v0.2 Proves (Beyond Synthetic Converters)
Commercial translators (like Spectral Core SQL Tran / Logic Proof) test against synthetic rows. ParityGate is built for **independent cutover sign-off on real recorded workloads**:
1. **Committed Row-Delta Verification:** Compares actual committed table state (catching PostgreSQL `EXCEPTION` subtransaction rollbacks, illegal `COMMIT` inside `EXCEPTION` blocks, and lost `PRAGMA AUTONOMOUS_TRANSACTION` audit rows)—not just return values.
2. **Oracle-vs-Oracle Self-Diff Noise Masking:** Automatically detects volatile columns (`SYSDATE`, sequences) across two baseline runs and masks them without hand-written ignore lists.
3. **Comparator-Coupled Mutation Coverage:** Injects synthetic faults and routes them through the actual comparator—if a workload never exercises a procedure or the comparator is blind, the procedure is flagged `UNTESTED_MUTATION_BLIND` instead of falsely passing.
4. **Keyed HMAC-SHA256 Signed Audit Artifacts:** Cryptographically signed cutover evidence verifiable offline via `--verify-artifact`.

### 10-Second Zero-Dependency Demo & Soundness Self-Test

```bash
python3 paritygate.py --self-test
python3 paritygate.py --demo --report paritygate-cutover-report.html
```

All 10 benchmark traps in v0.2 are **verified real Oracle vs. PostgreSQL 18 behavioral divergences** (including `ora2pg 25.0` banking failures: `EXCEPTION` block rollback, `COMMIT` inside `EXCEPTION`, `NUMBER(5) -> INTEGER` day-count division truncation, `LEAST(5000, NULL)`, and `SUBSTR(pan, -4)` full card-number leak).

### Live Two-Engine Mode (Oracle 23ai Free + PostgreSQL 18)

```bash
docker compose up -d
pip install oracledb psycopg[binary] pyyaml
python3 paritygate.py \
  --oracle-dsn "system/ParityGate2026@localhost:1521/FREEPDB1" \
  --postgres-dsn "postgresql://postgres:ParityGate2026@localhost:5432/postgres" \
  --spec benchmarks/traps_spec.yaml
```

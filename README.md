# ParityGate

**AI converted your PL/SQL to PostgreSQL. Every object compiled. Your migration still isn't safe.**

**ParityGate** is a self-hosted, zero-PII-egress **Behavioral Equivalence & Differential Verification Engine** for legacy database migrations (Oracle PL/SQL → PostgreSQL, with SQL Server T-SQL and COBOL adapters next).

Instead of trusting "90% converted" syntax scores, ParityGate runs both engines side-by-side against deterministic boundary/fuzz vectors and proves equivalence across **4 surfaces**:
1. **Result Sets & Return Values** (catching `'' == NULL`, `||` NULL propagation, `NUMBER` half-up vs banker's rounding, `ADD_MONTHS` month-end snapping, `CONNECT BY` DFS vs BFS ordering)
2. **Written-Row Side Effects** (catching `PRAGMA AUTONOMOUS_TRANSACTION` audit rows silently rolled back in Postgres)
3. **Error / Exception Paths** (catching `ORA-01476` / `SQLCODE` errors silently swallowed by `WHEN OTHERS`)
4. **Mutation Catch-Rate Proof** (injects synthetic faults into the target to prove your verification harness isn't rubber-stamping broken code)

## 10-Second Zero-Dependency Demo

```bash
python3 paritygate.py --demo --report paritygate-cutover-report.html
```

This runs 10 real Oracle→PostgreSQL silent-bug traps where AI-converted code **compiles cleanly and passes naive unit tests**, catches every silent drift, computes a **100% mutation catch rate**, and generates a **SHA-256 signed HTML Cutover Audit Report**.

## Live Two-Engine Mode (Oracle 23ai Free + PostgreSQL 18)

```bash
docker compose up -d
pip install oracledb psycopg[binary] pyyaml
python3 paritygate.py \
  --oracle-dsn "system/ParityGate2026@localhost:1521/FREEPDB1" \
  --postgres-dsn "postgresql://postgres:ParityGate2026@localhost:5432/postgres" \
  --spec benchmarks/traps_spec.yaml
```

## License
MIT (Core CLI) · Commercial VPC Enterprise License for multi-schema CI/CD & Signed Cutover Triage Ledgers.

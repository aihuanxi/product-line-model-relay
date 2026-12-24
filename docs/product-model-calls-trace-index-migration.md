# `product_model_calls` Trace & Correlation Index Migration Runbook

## Why These Indexes Are Excluded from Startup `AutoMigrate`

`model.ProductModelCall` stores optional `correlation_id` and `trace_id` values with `NOT NULL DEFAULT ''`.
Attaching GORM's `index` struct tag to those columns causes two production hazards:

1. **Startup write lock**: GORM `AutoMigrate` runs blocking `CREATE INDEX` DDL on startup, which blocks hot `INSERT`/`UPDATE` traffic on `product_model_calls`.
2. **B-tree bloat on `''`**: Most historical and non-correlated rows store empty strings (`''`), creating skewed single-column indexes that waste storage/cache and still require filtering by `product_id` and sorting by `created_at DESC`.

Therefore, `ProductModelCall.CorrelationID` and `ProductModelCall.TraceID` intentionally omit GORM `index` tags, and operators apply composite indexes out-of-band.

## PostgreSQL (Recommended — Online Partial Composite Indexes)

Run [bin/migration_product_model_calls_trace_indexes_pg.sql](../bin/migration_product_model_calls_trace_indexes_pg.sql) **outside** any transaction block (or invoke `model.EnsureProductModelCallTraceIndexes(ctx, db)` from an explicit maintenance job with autocommit):

```bash
psql "$SQL_DSN" -v ON_ERROR_STOP=1 -f bin/migration_product_model_calls_trace_indexes_pg.sql
```

This creates:
- `idx_product_model_calls_product_correlation_created_at` on `(product_id, correlation_id, created_at) WHERE correlation_id <> ''`
- `idx_product_model_calls_product_trace_created_at` on `(product_id, trace_id, created_at) WHERE trace_id <> ''`

Verify both indexes are valid before dropping legacy single-column indexes:

```sql
SELECT c.relname, i.indisvalid
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN (
  'idx_product_model_calls_product_correlation_created_at',
  'idx_product_model_calls_product_trace_created_at'
);
```

## MySQL 8.0+ (Guarded Online DDL)

MySQL does not support partial B-tree indexes. Use [bin/migration_product_model_calls_trace_indexes_mysql.sql](../bin/migration_product_model_calls_trace_indexes_mysql.sql) during a low-traffic window (or via `gh-ost` / `pt-online-schema-change` for very large tables). The script checks `information_schema.statistics` before issuing `ALTER TABLE ... ALGORITHM=INPLACE, LOCK=NONE`.

-- PostgreSQL online migration for product_model_calls correlation/trace lookup indexes.
-- Run OUTSIDE a transaction block (e.g., `psql -v ON_ERROR_STOP=1 -f ...`) so
-- CONCURRENTLY builds do not block hot product relay writes.

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_product_model_calls_product_correlation_created_at
  ON product_model_calls (product_id, correlation_id, created_at)
  WHERE correlation_id <> '';

CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_product_model_calls_product_trace_created_at
  ON product_model_calls (product_id, trace_id, created_at)
  WHERE trace_id <> '';

-- Optional cleanup: drop legacy single-column full-table indexes that bloated B-trees with ''
-- ONLY after verifying the partial composite indexes above are VALID (`pg_index.indisvalid = true`).
DROP INDEX CONCURRENTLY IF EXISTS idx_product_model_calls_correlation_id;
DROP INDEX CONCURRENTLY IF EXISTS idx_product_model_calls_trace_id;

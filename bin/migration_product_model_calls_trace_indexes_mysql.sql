-- MySQL 8.0+ guarded online migration for product_model_calls correlation/trace lookup indexes.
-- Note: MySQL does not support partial B-tree indexes (`WHERE correlation_id <> ''`).
-- Run during a low-traffic maintenance window or via gh-ost / pt-online-schema-change on large tables.
-- Guarded with `information_schema.statistics` checks so re-execution is idempotent.

SET @has_corr_idx := (
  SELECT COUNT(1)
  FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'product_model_calls'
    AND index_name = 'idx_product_model_calls_product_correlation_created_at'
);
SET @sql_corr := IF(
  @has_corr_idx = 0,
  'ALTER TABLE product_model_calls ADD INDEX idx_product_model_calls_product_correlation_created_at (product_id, correlation_id, created_at), ALGORITHM=INPLACE, LOCK=NONE',
  'SELECT 1'
);
PREPARE stmt_corr FROM @sql_corr;
EXECUTE stmt_corr;
DEALLOCATE PREPARE stmt_corr;

SET @has_trace_idx := (
  SELECT COUNT(1)
  FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'product_model_calls'
    AND index_name = 'idx_product_model_calls_product_trace_created_at'
);
SET @sql_trace := IF(
  @has_trace_idx = 0,
  'ALTER TABLE product_model_calls ADD INDEX idx_product_model_calls_product_trace_created_at (product_id, trace_id, created_at), ALGORITHM=INPLACE, LOCK=NONE',
  'SELECT 1'
);
PREPARE stmt_trace FROM @sql_trace;
EXECUTE stmt_trace;
DEALLOCATE PREPARE stmt_trace;

-- Optional guarded cleanup of legacy single-column indexes created by earlier AutoMigrate builds:
SET @has_legacy_corr := (
  SELECT COUNT(1)
  FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'product_model_calls'
    AND index_name = 'idx_product_model_calls_correlation_id'
);
SET @sql_drop_corr := IF(
  @has_legacy_corr > 0,
  'ALTER TABLE product_model_calls DROP INDEX idx_product_model_calls_correlation_id, ALGORITHM=INPLACE, LOCK=NONE',
  'SELECT 1'
);
PREPARE stmt_drop_corr FROM @sql_drop_corr;
EXECUTE stmt_drop_corr;
DEALLOCATE PREPARE stmt_drop_corr;

SET @has_legacy_trace := (
  SELECT COUNT(1)
  FROM information_schema.statistics
  WHERE table_schema = DATABASE()
    AND table_name = 'product_model_calls'
    AND index_name = 'idx_product_model_calls_trace_id'
);
SET @sql_drop_trace := IF(
  @has_legacy_trace > 0,
  'ALTER TABLE product_model_calls DROP INDEX idx_product_model_calls_trace_id, ALGORITHM=INPLACE, LOCK=NONE',
  'SELECT 1'
);
PREPARE stmt_drop_trace FROM @sql_drop_trace;
EXECUTE stmt_drop_trace;
DEALLOCATE PREPARE stmt_drop_trace;

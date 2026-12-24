package model

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"
)

const (
	ProductModelCallCorrelationIndexName = "idx_product_model_calls_product_correlation_created_at"
	ProductModelCallTraceIndexName       = "idx_product_model_calls_product_trace_created_at"

	LegacyProductModelCallCorrelationIndexName = "idx_product_model_calls_correlation_id"
	LegacyProductModelCallTraceIndexName       = "idx_product_model_calls_trace_id"
)

type ProductModelCallIndexSpec struct {
	Name       string
	SQL        string
	DropLegacy string
}

// ProductModelCallTraceIndexStatements returns dialect-specific DDL statements to create
// composite trace/correlation indexes on product_model_calls without startup AutoMigrate locking.
//
// PostgreSQL and SQLite use partial composite indexes (`WHERE correlation_id <> ''` / `WHERE trace_id <> ''`)
// so empty-string rows never bloat the B-tree, and PostgreSQL uses `CREATE INDEX CONCURRENTLY IF NOT EXISTS`
// so hot writes are not blocked (must run outside an explicit transaction).
//
// MySQL does not support partial B-tree indexes; statements use online DDL (`ALGORITHM=INPLACE, LOCK=NONE`)
// and must be guarded by checking `information_schema.statistics` before execution.
func ProductModelCallTraceIndexStatements(dialect string) ([]ProductModelCallIndexSpec, error) {
	switch strings.ToLower(strings.TrimSpace(dialect)) {
	case "postgres", "postgresql":
		return []ProductModelCallIndexSpec{
			{
				Name: ProductModelCallCorrelationIndexName,
				SQL: fmt.Sprintf(
					"CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON product_model_calls (product_id, correlation_id, created_at) WHERE correlation_id <> ''",
					ProductModelCallCorrelationIndexName,
				),
				DropLegacy: fmt.Sprintf(
					"DROP INDEX CONCURRENTLY IF EXISTS %s",
					LegacyProductModelCallCorrelationIndexName,
				),
			},
			{
				Name: ProductModelCallTraceIndexName,
				SQL: fmt.Sprintf(
					"CREATE INDEX CONCURRENTLY IF NOT EXISTS %s ON product_model_calls (product_id, trace_id, created_at) WHERE trace_id <> ''",
					ProductModelCallTraceIndexName,
				),
				DropLegacy: fmt.Sprintf(
					"DROP INDEX CONCURRENTLY IF EXISTS %s",
					LegacyProductModelCallTraceIndexName,
				),
			},
		}, nil
	case "sqlite", "sqlite3":
		return []ProductModelCallIndexSpec{
			{
				Name: ProductModelCallCorrelationIndexName,
				SQL: fmt.Sprintf(
					"CREATE INDEX IF NOT EXISTS %s ON product_model_calls (product_id, correlation_id, created_at) WHERE correlation_id <> ''",
					ProductModelCallCorrelationIndexName,
				),
				DropLegacy: fmt.Sprintf("DROP INDEX IF EXISTS %s", LegacyProductModelCallCorrelationIndexName),
			},
			{
				Name: ProductModelCallTraceIndexName,
				SQL: fmt.Sprintf(
					"CREATE INDEX IF NOT EXISTS %s ON product_model_calls (product_id, trace_id, created_at) WHERE trace_id <> ''",
					ProductModelCallTraceIndexName,
				),
				DropLegacy: fmt.Sprintf("DROP INDEX IF EXISTS %s", LegacyProductModelCallTraceIndexName),
			},
		}, nil
	case "mysql":
		return []ProductModelCallIndexSpec{
			{
				Name: ProductModelCallCorrelationIndexName,
				SQL: fmt.Sprintf(
					"ALTER TABLE product_model_calls ADD INDEX %s (product_id, correlation_id, created_at), ALGORITHM=INPLACE, LOCK=NONE",
					ProductModelCallCorrelationIndexName,
				),
				DropLegacy: fmt.Sprintf(
					"ALTER TABLE product_model_calls DROP INDEX %s, ALGORITHM=INPLACE, LOCK=NONE",
					LegacyProductModelCallCorrelationIndexName,
				),
			},
			{
				Name: ProductModelCallTraceIndexName,
				SQL: fmt.Sprintf(
					"ALTER TABLE product_model_calls ADD INDEX %s (product_id, trace_id, created_at), ALGORITHM=INPLACE, LOCK=NONE",
					ProductModelCallTraceIndexName,
				),
				DropLegacy: fmt.Sprintf(
					"ALTER TABLE product_model_calls DROP INDEX %s, ALGORITHM=INPLACE, LOCK=NONE",
					LegacyProductModelCallTraceIndexName,
				),
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported database dialect for product_model_calls trace indexes: %q", dialect)
	}
}

// EnsureProductModelCallTraceIndexes applies the online trace/correlation composite indexes
// when invoked explicitly by an operator migration job (NEVER called from startup AutoMigrate).
// For PostgreSQL, db MUST NOT be inside an open transaction because CREATE INDEX CONCURRENTLY
// cannot execute inside a transaction block.
func EnsureProductModelCallTraceIndexes(ctx context.Context, db *gorm.DB) error {
	if db == nil {
		return errors.New("database handle is nil")
	}
	dialect := strings.ToLower(strings.TrimSpace(db.Dialector.Name()))
	specs, err := ProductModelCallTraceIndexStatements(dialect)
	if err != nil {
		return err
	}
	session := db.WithContext(ctx).Session(&gorm.Session{SkipDefaultTransaction: true})
	for _, spec := range specs {
		if dialect == "mysql" {
			var existing int64
			if err := session.Raw(
				`SELECT COUNT(1) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = 'product_model_calls' AND index_name = ?`,
				spec.Name,
			).Scan(&existing).Error; err != nil {
				return fmt.Errorf("check mysql index %s: %w", spec.Name, err)
			}
			if existing > 0 {
				continue
			}
		}
		if err := session.Exec(spec.SQL).Error; err != nil {
			return fmt.Errorf("create index %s: %w", spec.Name, err)
		}
	}
	return nil
}

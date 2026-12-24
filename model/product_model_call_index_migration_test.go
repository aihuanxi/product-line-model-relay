package model

import (
	"testing"

	"github.com/glebarez/sqlite"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestProductModelCallAutoMigrateOmitsBloatedTraceIndexes(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})

	require.NoError(t, db.AutoMigrate(&ProductModelCall{}))

	// AutoMigrate must NOT create full-table single-column indexes on empty-string correlation_id/trace_id.
	assert.False(t, db.Migrator().HasIndex(&ProductModelCall{}, LegacyProductModelCallCorrelationIndexName))
	assert.False(t, db.Migrator().HasIndex(&ProductModelCall{}, LegacyProductModelCallTraceIndexName))
	assert.False(t, db.Migrator().HasIndex(&ProductModelCall{}, "CorrelationID"))
	assert.False(t, db.Migrator().HasIndex(&ProductModelCall{}, "TraceID"))
}

func TestProductModelCallTraceIndexStatementsAndEnsure(t *testing.T) {
	pgSpecs, err := ProductModelCallTraceIndexStatements("postgres")
	require.NoError(t, err)
	require.Len(t, pgSpecs, 2)
	assert.Equal(
		t,
		"CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_product_model_calls_product_correlation_created_at ON product_model_calls (product_id, correlation_id, created_at) WHERE correlation_id <> ''",
		pgSpecs[0].SQL,
	)
	assert.Equal(
		t,
		"CREATE INDEX CONCURRENTLY IF NOT EXISTS idx_product_model_calls_product_trace_created_at ON product_model_calls (product_id, trace_id, created_at) WHERE trace_id <> ''",
		pgSpecs[1].SQL,
	)
	assert.Contains(t, pgSpecs[0].DropLegacy, "DROP INDEX CONCURRENTLY IF EXISTS idx_product_model_calls_correlation_id")
	assert.Contains(t, pgSpecs[1].DropLegacy, "DROP INDEX CONCURRENTLY IF EXISTS idx_product_model_calls_trace_id")

	mysqlSpecs, err := ProductModelCallTraceIndexStatements("mysql")
	require.NoError(t, err)
	require.Len(t, mysqlSpecs, 2)
	assert.Contains(t, mysqlSpecs[0].SQL, "ALGORITHM=INPLACE, LOCK=NONE")
	assert.Contains(t, mysqlSpecs[1].SQL, "ALGORITHM=INPLACE, LOCK=NONE")

	_, err = ProductModelCallTraceIndexStatements("unknown")
	require.Error(t, err)
	require.Error(t, EnsureProductModelCallTraceIndexes(t.Context(), nil))

	// Explicit helper creates partial composite indexes idempotently on SQLite.
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	t.Cleanup(func() {
		if sqlDB, sqlErr := db.DB(); sqlErr == nil {
			_ = sqlDB.Close()
		}
	})
	require.NoError(t, db.AutoMigrate(&ProductModelCall{}))
	require.NoError(t, EnsureProductModelCallTraceIndexes(t.Context(), db))
	// Second invocation must be idempotent.
	require.NoError(t, EnsureProductModelCallTraceIndexes(t.Context(), db))

	assert.True(t, db.Migrator().HasIndex(&ProductModelCall{}, ProductModelCallCorrelationIndexName))
	assert.True(t, db.Migrator().HasIndex(&ProductModelCall{}, ProductModelCallTraceIndexName))
}

package control

import (
	"fmt"
	"slices"
)

const schemaVersion = 3

// Keep each generation's portable row order fixed. Zero timestamps denote
// live snapshots and referenced chunks respectively.
var schemaV3 = []schemaTable{
	{name: "snapshots", textCols: "snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature", intCols: "logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at", primary: "snapshot_id", index: "project_id,state,created_at", secondIndex: "source_sandbox_id"},
	{name: "snapshot_chunks", textCols: "chunk_key,project_id,cipher_sha256", intCols: "size_bytes,ref_count,created_at,unreferenced_at", primary: "chunk_key", index: "ref_count,unreferenced_at", secondIndex: "project_id"},
	{name: "snapshot_chunk_refs", textCols: "snapshot_id,chunk_key", primary: "snapshot_id,chunk_key", index: "chunk_key"},
	{name: "snapshot_quota_limits", textCols: "scope_kind,scope_id", intCols: "max_snapshots,max_snapshot_mib,updated_at", primary: "scope_kind,scope_id"},
}

var schemaTables = slices.Concat(schemaV2, schemaV3)

// The writer lock covers all dialects. MySQL DDL implicitly commits, so
// each step is restartable and advances its marker only after validation.
func migrateSchema(db *storeDB, version int) error {
	if version < 2 {
		if err := migrateStep(db, 2, schemaV2); err != nil {
			return err
		}
	} else if err := validateTables(db, schemaV2); err != nil {
		return err
	}
	if version < 3 {
		return migrateStep(db, 3, schemaV3)
	}
	return validateTables(db, schemaV3)
}

func migrateStep(db *storeDB, next int, tables []schemaTable) error {
	var q querier = db
	var tx *storeTx
	if !db.mysql {
		var err error
		tx, err = db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		q = tx
	}
	for _, t := range tables {
		for _, stmt := range t.ddl(db.mysql) {
			if _, err := q.Exec(stmt); err != nil {
				return err
			}
		}
	}
	if err := validateTables(q, tables); err != nil {
		return err
	}
	stmt := fmt.Sprintf("PRAGMA user_version=%d", next)
	if db.cloud() {
		stmt = fmt.Sprintf("UPDATE control_schema SET version=%d WHERE version=%d", next, next-1)
	}
	result, err := q.Exec(stmt)
	if err != nil {
		return err
	}
	if db.cloud() {
		if count, err := result.RowsAffected(); err != nil || count != 1 {
			return fmt.Errorf("could not confirm control schema version %d", next)
		}
	}
	if tx != nil {
		return tx.Commit()
	}
	return nil
}

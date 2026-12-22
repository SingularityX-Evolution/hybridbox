package control

import (
	"database/sql"
	"errors"
	"time"

	"github.com/SingularityX-Evolution/hybridbox/internal/protocol"
)

// Fixed SQL statements shared across SQLite, PostgreSQL, and MySQL (via mysqlStatement).
const (
	sqlInsertSnapshot = `INSERT INTO snapshots(snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature,logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)`

	sqlSelectSnapshotByID = `SELECT snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature,logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at FROM snapshots WHERE snapshot_id=$1`

	sqlListLiveSnapshotsByProject = `SELECT snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature,logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at FROM snapshots WHERE project_id=$1 AND deleted_at=0 ORDER BY created_at DESC, snapshot_id DESC`

	sqlListLiveSnapshotsBySandbox = `SELECT snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature,logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at FROM snapshots WHERE project_id=$1 AND source_sandbox_id=$2 AND deleted_at=0 ORDER BY created_at DESC, snapshot_id DESC`

	sqlListReadySnapshotsForMetering = `SELECT snapshot_id,org_id,project_id,owner_subject,source_sandbox_id,parent_snapshot_id,name,format,state,reason,arch,manifest_sha256,wrapped_dek,signature,logical_bytes,stored_bytes,chunk_count,created_at,updated_at,deleted_at FROM snapshots WHERE state='ready' AND deleted_at=0 AND stored_bytes>0 AND snapshot_id>$1 ORDER BY snapshot_id ASC LIMIT 100`

	sqlMarkSnapshotReady = `UPDATE snapshots SET state=$1,reason=$2,manifest_sha256=$3,signature=$4,logical_bytes=$5,stored_bytes=$6,chunk_count=$7,updated_at=$8 WHERE snapshot_id=$9 AND state='creating' AND deleted_at=0`

	sqlMarkSnapshotFailed = `UPDATE snapshots SET state='failed',reason=$1,updated_at=$2 WHERE snapshot_id=$3 AND state='creating' AND deleted_at=0`

	sqlFailCreatingSnapshotsByProject = `UPDATE snapshots SET state='failed',reason=$1,updated_at=$2 WHERE project_id=$3 AND state='creating' AND deleted_at=0`

	sqlMarkSnapshotDeleting = `UPDATE snapshots SET state='deleting',deleted_at=$1,updated_at=$1 WHERE snapshot_id=$2 AND deleted_at=0`

	sqlSelectDeletedSnapshotsForGCAfter = `SELECT snapshot_id,project_id FROM snapshots WHERE state='deleting' AND reason!='gc_complete' AND deleted_at>0 AND deleted_at<=$1 AND snapshot_id>$2 ORDER BY snapshot_id ASC LIMIT 100`

	sqlMarkSnapshotGCComplete = `UPDATE snapshots SET reason='gc_complete',updated_at=$1 WHERE snapshot_id=$2 AND state='deleting'`

	// Explicit table qualification avoids PostgreSQL SQLSTATE 42702 while translating cleanly for MySQL.
	sqlUpsertSnapshotChunk = `INSERT INTO snapshot_chunks(chunk_key,project_id,cipher_sha256,size_bytes,ref_count,created_at,unreferenced_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(chunk_key) DO UPDATE SET ref_count=snapshot_chunks.ref_count+excluded.ref_count,unreferenced_at=0`

	sqlInsertOrphanSnapshotChunk = `INSERT INTO snapshot_chunks(chunk_key,project_id,cipher_sha256,size_bytes,ref_count,created_at,unreferenced_at) VALUES($1,$2,$3,$4,0,$5,$6) ON CONFLICT(chunk_key) DO NOTHING`

	sqlSelectSnapshotChunkState = `SELECT project_id,ref_count,unreferenced_at FROM snapshot_chunks WHERE chunk_key=$1`

	sqlInsertSnapshotChunkRef = `INSERT INTO snapshot_chunk_refs(snapshot_id,chunk_key) VALUES($1,$2) ON CONFLICT(snapshot_id,chunk_key) DO NOTHING`

	sqlListSnapshotChunkKeys = `SELECT chunk_key FROM snapshot_chunk_refs WHERE snapshot_id=$1 ORDER BY chunk_key ASC`

	sqlListSnapshotChunkKeysPage = `SELECT chunk_key FROM snapshot_chunk_refs WHERE snapshot_id=$1 ORDER BY chunk_key ASC LIMIT $2 OFFSET $3`

	sqlCountSnapshotChunkRefs = `SELECT COUNT(*) FROM snapshot_chunk_refs WHERE snapshot_id=$1`

	sqlDeleteSnapshotChunkRefs = `DELETE FROM snapshot_chunk_refs WHERE snapshot_id=$1`

	sqlDecrementSnapshotChunkRef = `UPDATE snapshot_chunks SET ref_count=ref_count-1 WHERE chunk_key=$1 AND ref_count>0`

	sqlMarkSnapshotChunkUnreferenced = `UPDATE snapshot_chunks SET unreferenced_at=$1 WHERE chunk_key=$2 AND ref_count=0 AND unreferenced_at=0`

	sqlSelectExpiredOrphanChunksAfter = `SELECT chunk_key,unreferenced_at FROM snapshot_chunks WHERE ref_count=0 AND unreferenced_at>0 AND unreferenced_at<=$1 AND chunk_key>$2 ORDER BY chunk_key ASC LIMIT 100`

	sqlDeleteClaimedOrphanChunk = `DELETE FROM snapshot_chunks WHERE chunk_key=$1 AND ref_count=0`

	sqlSelectSnapshotQuotaLimits = `SELECT scope_kind,max_snapshots,max_snapshot_mib FROM snapshot_quota_limits WHERE (scope_kind='user' AND scope_id=$1) OR (scope_kind='project' AND scope_id=$2) OR (scope_kind='org' AND scope_id=$3)`

	sqlUpsertSnapshotQuotaLimit = `INSERT INTO snapshot_quota_limits(scope_kind,scope_id,max_snapshots,max_snapshot_mib,updated_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT(scope_kind,scope_id) DO UPDATE SET max_snapshots=excluded.max_snapshots,max_snapshot_mib=excluded.max_snapshot_mib,updated_at=excluded.updated_at`

	sqlSumSnapshotQuotaUser = `SELECT COUNT(*),COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE project_id=$1 AND owner_subject=$2 AND deleted_at=0 AND (state='creating' OR state='ready')`

	sqlSumSnapshotQuotaProject = `SELECT COUNT(*),COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE project_id=$1 AND deleted_at=0 AND (state='creating' OR state='ready')`

	sqlSumSnapshotQuotaOrg = `SELECT COUNT(*),COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE org_id=$1 AND deleted_at=0 AND (state='creating' OR state='ready')`

	sqlSumReadySnapshotBytesUser = `SELECT COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE project_id=$1 AND owner_subject=$2 AND deleted_at=0 AND state='ready'`

	sqlSumReadySnapshotBytesProject = `SELECT COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE project_id=$1 AND deleted_at=0 AND state='ready'`

	sqlSumReadySnapshotBytesOrg = `SELECT COALESCE(SUM(stored_bytes),0) FROM snapshots WHERE org_id=$1 AND deleted_at=0 AND state='ready'`

	sqlDeleteObjectByKey = `DELETE FROM objects WHERE kind=$1 AND id=$2`
)

func scanSnapshotRow(scan func(...any) error) (protocol.Snapshot, error) {
	var s protocol.Snapshot
	var createdMS, updatedMS, deletedMS int64
	if err := scan(
		&s.SnapshotID, &s.OrgID, &s.Project, &s.Owner, &s.SourceSandboxID,
		&s.ParentSnapshotID, &s.Name, &s.Format, &s.State, &s.Reason,
		&s.Arch, &s.ManifestSHA256, &s.WrappedDEK, &s.Signature,
		&s.LogicalBytes, &s.StoredBytes, &s.ChunkCount,
		&createdMS, &updatedMS, &deletedMS,
	); err != nil {
		return protocol.Snapshot{}, err
	}
	if createdMS > 0 {
		s.CreatedAt = time.UnixMilli(createdMS).UTC()
	}
	if updatedMS > 0 {
		s.UpdatedAt = time.UnixMilli(updatedMS).UTC()
	}
	if deletedMS > 0 {
		s.DeletedAt = time.UnixMilli(deletedMS).UTC()
	}
	return s, nil
}

func getSnapshotByID(q querier, id string) (protocol.Snapshot, bool, error) {
	row := q.QueryRow(sqlSelectSnapshotByID, id)
	s, err := scanSnapshotRow(row.Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.Snapshot{}, false, nil
	}
	if err != nil {
		return protocol.Snapshot{}, false, err
	}
	return s, true, nil
}

func listLiveSnapshots(q querier, projectID, sandboxID string) ([]protocol.Snapshot, error) {
	var rows *sql.Rows
	var err error
	if sandboxID != "" {
		rows, err = q.Query(sqlListLiveSnapshotsBySandbox, projectID, sandboxID)
	} else {
		rows, err = q.Query(sqlListLiveSnapshotsByProject, projectID)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.Snapshot, 0)
	for rows.Next() {
		s, err := scanSnapshotRow(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func listSnapshotChunkKeys(q querier, snapshotID string) ([]string, error) {
	rows, err := q.Query(sqlListSnapshotChunkKeys, snapshotID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

func listSnapshotChunkKeysPage(q querier, snapshotID string, limit, offset int) ([]string, error) {
	rows, err := q.Query(sqlListSnapshotChunkKeysPage, snapshotID, limit, offset)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0, limit)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

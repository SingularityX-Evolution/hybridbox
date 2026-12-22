package control

import (
	"errors"
	"strings"
)

// Column order is also the portable v2 row format. Timestamps are Unix
// milliseconds, flags are 0/1 and an open window has closed_at = 0.
type schemaTable struct {
	name, textCols, intCols, primary, unique, index, secondIndex string
}

var schemaV2 = []schemaTable{
	{name: "organizations", textCols: "org_id,slug,name,created_by", intCols: "personal,created_at,disabled", primary: "org_id", unique: "slug"},
	{name: "projects", textCols: "project_id,org_id,slug,name,created_by", intCols: "created_at,disabled", primary: "project_id", unique: "org_id,slug"},
	{name: "memberships", textCols: "project_id,subject,org_id,role,added_by", intCols: "added_at,revoked", primary: "project_id,subject"},
	{name: "quota_limits", textCols: "scope_kind,scope_id", intCols: "max_active_sandboxes,max_active_vcpu,max_active_memory_mib,max_disk_gib", primary: "scope_kind,scope_id"},
	{name: "quota_reservations", textCols: "sandbox_id,org_id,project_id,owner_subject,state", intCols: "vcpu,memory_mib,disk_gib,updated_at", primary: "sandbox_id", index: "project_id,owner_subject,state"},
	{name: "metering_windows", textCols: "window_id,sandbox_id,boot_id,org_id,project_id,subject,node_id,close_reason", intCols: "generation,vcpu,memory_mib,opened_at,last_tick_at,closed_at", primary: "window_id", unique: "sandbox_id,generation,boot_id"},
	{name: "metering_ledger", textCols: "entry_id,idem_key,org_id,project_id,subject,sandbox_id,node_id,metric_kind,source", intCols: "delta,window_start,window_end,recorded_at", primary: "entry_id", unique: "idem_key", index: "project_id,subject,metric_kind,recorded_at"},
	{name: "metering_balances", textCols: "scope_kind,scope_id,metric_kind", intCols: "balance_units", primary: "scope_kind,scope_id,metric_kind"},
}

func (t schemaTable) columns() string {
	if t.intCols == "" {
		return t.textCols
	}
	return t.textCols + "," + t.intCols
}

func (t schemaTable) ddl(mysql bool) []string {
	var cols []string
	indexes := "," + t.primary + "," + t.unique + "," + t.index + "," + t.secondIndex + ","
	for _, col := range strings.Split(t.textCols, ",") {
		typ := "TEXT"
		if mysql && strings.Contains(indexes, ","+col+",") {
			typ = "VARBINARY(255)"
			switch col {
			case "subject", "owner_subject", "scope_id", "idem_key", "boot_id", "chunk_key":
				typ = "VARBINARY(1024)"
			}
		}
		cols = append(cols, col+" "+typ+" NOT NULL")
	}
	for _, col := range strings.FieldsFunc(t.intCols, func(r rune) bool { return r == ',' }) {
		cols = append(cols, col+" BIGINT NOT NULL")
	}
	cols = append(cols, "PRIMARY KEY("+t.primary+")")
	if t.unique != "" {
		cols = append(cols, "UNIQUE("+t.unique+")")
	}
	suffix := ""
	if mysql {
		suffix = " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
	}
	var statements []string
	for i, index := range []string{t.index, t.secondIndex} {
		if index == "" {
			continue
		}
		name := "idx_" + t.name
		if i > 0 {
			name += "_2"
		}
		if mysql {
			cols = append(cols, "INDEX "+name+"("+index+")")
		} else {
			statements = append(statements, "CREATE INDEX IF NOT EXISTS "+name+" ON "+t.name+"("+index+")")
		}
	}
	create := "CREATE TABLE IF NOT EXISTS " + t.name + "(" + strings.Join(cols, ",") + ")" + suffix
	return append([]string{create}, statements...)
}

func validateTables(q querier, tables []schemaTable) error {
	for _, t := range tables {
		rows, err := q.Query("SELECT " + t.columns() + " FROM " + t.name + " WHERE 1=0")
		if err != nil {
			return err
		}
		if err = errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
	}
	return nil
}

// migrate_service.go —— 一次性数据迁移：导入行 service 命名对齐。
// 旧版导入解析用 scheme 推断 service（http/https/tcp），扫描产物用
// collect.ServiceName(port)；不一致的导入行会被 diff 的服务退役规则永久
// 判为「已下线」幽灵行。本迁移把受影响的导入行一次性重命名到 ServiceName。
// 通过 settings 键 mig_import_service_v1 保证只跑一次。

package store

import (
	"fmt"
	"strings"
)

// MigrateImportServiceKeys 把 source='import' 且 port>0 的行重键为
// service == fn(port)。fn 注入 collect.ServiceName，避免 store 依赖 collect。
// 唯一索引冲突时（已有同键规范行）删除旧导入行，保留规范行。
func (s *Store) MigrateImportServiceKeys(fn func(port int) string) error {
	if v, _ := s.GetSetting("mig_import_service_v1"); v != "" {
		return nil
	}
	ids, err := s.db.Query("SELECT id, port, service FROM assets WHERE source='import' AND port>0")
	if err != nil {
		return fmt.Errorf("mig import service: %w", err)
	}
	type row struct {
		id      int64
		port    int
		service string
	}
	var rows []row
	for ids.Next() {
		var r row
		if err := ids.Scan(&r.id, &r.port, &r.service); err != nil {
			ids.Close()
			return err
		}
		rows = append(rows, r)
	}
	ids.Close()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmtUpd, err := tx.Prepare("UPDATE assets SET service=? WHERE id=?")
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	stmtDel, err := tx.Prepare("DELETE FROM assets WHERE id=?")
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, r := range rows {
		want := fn(r.port)
		if want == r.service {
			continue
		}
		if _, err := stmtUpd.Exec(want, r.id); err != nil {
			// 与既有规范行唯一索引冲突：删旧导入行，保留规范行。
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				if _, derr := stmtDel.Exec(r.id); derr != nil {
					_ = tx.Rollback()
					return derr
				}
				continue
			}
			_ = tx.Rollback()
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_ = s.SetSetting("mig_import_service_v1", "1")
	return nil
}

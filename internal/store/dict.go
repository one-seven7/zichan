package store

// v6.5 导入字典存取：每项目一份「导入资产子域前缀」词条，
// 存 import_dicts 表（UNIQUE(project_id, word)，覆盖式保存）。

import (
	"time"
)

// importsProbeLimit 导入资产探测上限：单项目导入资产超过该数时截断
//（防御性限制，避免超大导入把重扫末段拖死；正常项目远达不到）。
const importsProbeLimit = 1000

// SetImportDict 覆盖式保存项目导入字典词条（先清后插，事务保证原子性）。
func (s *Store) SetImportDict(projectID string, words []string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM import_dicts WHERE project_id=?`, projectID); err != nil {
		return err
	}
	now := fmtTime(time.Now())
	for _, w := range words {
		if _, err := tx.Exec(`INSERT OR IGNORE INTO import_dicts(project_id,word,created_at) VALUES(?,?,?)`, projectID, w, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetImportDict 返回项目导入字典词条（按写入顺序）。
func (s *Store) GetImportDict(projectID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT word FROM import_dicts WHERE project_id=? ORDER BY id`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var w string
		if err := rows.Scan(&w); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

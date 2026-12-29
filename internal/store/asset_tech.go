package store

// asset_tech.go —— 按组件反查（v6.18.0）：资产 tech 逗号列表 → 关联表
// asset_tech(project_id, asset_id, tech, version)，索引化反查。一次性回填 + 写入同步。

import (
	"fmt"
	"strings"

	"zichan/internal/model"
)

// TechAgg 组件聚合行（/api/techs 数据源）。
type TechAgg struct {
	Tech       string `json:"tech"`
	Count      int    `json:"count"`
	Projects   int    `json:"projects"`
	SampleHost string `json:"sample_host"`
}

// backfillAssetTech 一次性回填：assets.tech 拆行入 asset_tech（settings 键幂等）。
func (s *Store) backfillAssetTech() error {
	if v, _ := s.GetSetting("asset_tech_backfill_v1"); v == "1" {
		return nil
	}
	rows, err := s.db.Query(`SELECT id, project_id, tech FROM assets WHERE tech<>""`)
	if err != nil {
		return fmt.Errorf("asset tech backfill: %w", err)
	}
	defer rows.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	stmt, err := tx.Prepare(`INSERT OR IGNORE INTO asset_tech(project_id,asset_id,tech,version) VALUES(?,?,?,"")`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for rows.Next() {
		var id int64
		var pid, tech string
		if err := rows.Scan(&id, &pid, &tech); err != nil {
			_ = tx.Rollback()
			return err
		}
		for _, t := range strings.Split(tech, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if _, err := stmt.Exec(pid, id, t); err != nil {
				_ = tx.Rollback()
				return fmt.Errorf("asset tech backfill insert: %w", err)
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.SetSetting("asset_tech_backfill_v1", "1")
}

// syncAssetTechByKeys 重建一批键对应资产的组件行（UpsertAssetsBatch 提交后调用）。
// 按键取 id+project_id+tech，逐资产 DELETE+INSERT（tech 空则只删不插）。
func (s *Store) syncAssetTechByKeys(projectID string, keys []model.AssetKey) error {
	if len(keys) == 0 {
		return nil
	}
	type pair struct {
		id   int64
		pid  string
		tech string
	}
	var pairs []pair
	for start := 0; start < len(keys); start += 400 {
		end := start + 400
		if end > len(keys) {
			end = len(keys)
		}
		chunk := keys[start:end]
		conds := make([]string, 0, len(chunk))
		args := []any{projectID}
		for _, k := range chunk {
			conds = append(conds, "(host=? AND ip=? AND port=? AND service=?)")
			args = append(args, k.Host, k.IP, k.Port, k.Service)
		}
		rows, err := s.db.Query(
			`SELECT id, project_id, tech FROM assets WHERE project_id=? AND (` + strings.Join(conds, " OR ") + `)`,
			args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p pair
			if err := rows.Scan(&p.id, &p.pid, &p.tech); err != nil {
				rows.Close()
				return err
			}
			pairs = append(pairs, p)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	delStmt, err := tx.Prepare(`DELETE FROM asset_tech WHERE asset_id=?`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	insStmt, err := tx.Prepare(`INSERT OR IGNORE INTO asset_tech(project_id,asset_id,tech,version) VALUES(?,?,?,"")`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, p := range pairs {
		if _, err := delStmt.Exec(p.id); err != nil {
			_ = tx.Rollback()
			return err
		}
		for _, t := range strings.Split(p.tech, ",") {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if _, err := insStmt.Exec(p.pid, p.id, t); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
	}
	return tx.Commit()
}

// ListTechs 组件聚合（GET /api/techs）：tech / 资产数 / 涉及项目数 / 样例 host。
// projectID 非空时限定项目。ORDER BY count DESC LIMIT 200。
func (s *Store) ListTechs(projectID string) ([]TechAgg, error) {
	where := ""
	args := []any{}
	if projectID != "" {
		where = " WHERE t.project_id=?"
		args = append(args, projectID)
	}
	q := `SELECT t.tech, COUNT(*), COUNT(DISTINCT t.project_id), ` +
		`(SELECT a.host FROM assets a WHERE a.id=t.asset_id LIMIT 1) ` +
		`FROM asset_tech t` + where + ` GROUP BY t.tech ORDER BY COUNT(*) DESC LIMIT 200`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TechAgg{}
	for rows.Next() {
		var g TechAgg
		if err := rows.Scan(&g.Tech, &g.Count, &g.Projects, &g.SampleHost); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"

	"zichan/internal/model"
)

// ErrNotFound 表示目标记录不存在。
var ErrNotFound = errors.New("记录不存在")

// 通用扫描列。
const projectCols = `id,name,remark,targets_raw,sources_json,interval_min,cron_spec,status,last_scan_at,created_at,updated_at`

func scanProject(row interface{ Scan(...any) error }) (*model.Project, error) {
	var p model.Project
	var lastScan, created, updated sql.NullString
	if err := row.Scan(&p.ID, &p.Name, &p.Remark, &p.TargetsRaw, &p.SourcesJSON,
		&p.IntervalMin, &p.CronSpec, &p.Status, &lastScan, &created, &updated); err != nil {
		return nil, err
	}
	if lastScan.Valid && lastScan.String != "" {
		if t, e := time.Parse(time.RFC3339, lastScan.String); e == nil {
			p.LastScanAt = &t
		}
	}
	p.CreatedAt = mustTime(created)
	p.UpdatedAt = mustTime(updated)
	return &p, nil
}

func mustTime(s sql.NullString) time.Time {
	if s.Valid && s.String != "" {
		if t, err := time.Parse(time.RFC3339, s.String); err == nil {
			return t
		}
	}
	return time.Now()
}

func fmtTime(t time.Time) string { return t.Local().Format(time.RFC3339) }

// CreateProject 新建项目。
func (s *Store) CreateProject(p *model.Project) error {
	now := time.Now()
	p.CreatedAt, p.UpdatedAt = now, now
	if p.Status == "" {
		p.Status = "idle"
	}
	if p.SourcesJSON == "" {
		p.SourcesJSON = "[]"
	}
	_, err := s.db.Exec(`INSERT INTO projects(`+projectCols+`) VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		p.ID, p.Name, p.Remark, p.TargetsRaw, p.SourcesJSON, p.IntervalMin, p.CronSpec, p.Status, nil, fmtTime(now), fmtTime(now))
	if err != nil {
		return fmt.Errorf("创建项目失败: %w", err)
	}
	return nil
}

// UpdateProject 更新项目可编辑字段。
func (s *Store) UpdateProject(p *model.Project) error {
	p.UpdatedAt = time.Now()
	_, err := s.db.Exec(`UPDATE projects SET name=?, remark=?, targets_raw=?, sources_json=?, interval_min=?, cron_spec=?, status=?, updated_at=? WHERE id=?`,
		p.Name, p.Remark, p.TargetsRaw, p.SourcesJSON, p.IntervalMin, p.CronSpec, p.Status, fmtTime(p.UpdatedAt), p.ID)
	return err
}

// MarkProjectScanFinished 扫描结束后回写状态与时间。
func (s *Store) MarkProjectScanFinished(projectID, status string) error {
	_, err := s.db.Exec(`UPDATE projects SET status=?, last_scan_at=?, updated_at=? WHERE id=?`,
		status, fmtTime(time.Now()), fmtTime(time.Now()), projectID)
	return err
}

// GetProject 按 ID 查询项目。
func (s *Store) GetProject(id string) (*model.Project, error) {
	row := s.db.QueryRow(`SELECT `+projectCols+` FROM projects WHERE id=?`, id)
	p, err := scanProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

// GetProjectByName 按名称查询项目（用于唯一性校验）。
func (s *Store) GetProjectByName(name string) (*model.Project, error) {
	row := s.db.QueryRow(`SELECT `+projectCols+` FROM projects WHERE name=?`, name)
	p, err := scanProject(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return p, err
}

// ListProjects 返回全部项目（按创建时间倒序）。
func (s *Store) ListProjects() ([]*model.Project, error) {
	rows, err := s.db.Query(`SELECT ` + projectCols + ` FROM projects ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ListDueProjects 到期项目的粗筛（调度器 tick 用，v6.13.3）：
// interval_min>0（间隔至少 1 分钟）且非 running 且「从未扫描或上次扫描早于 cutoff」。
// cutoff 由调用方取 now-1min（最小间隔），保证所有到期项目必然入选，无漏判；
// 精确的到期判断（按各项目 interval_min）仍由调度器 due() 复核。
// 原实现每分钟全表 ListProjects 后逐个过滤，项目多时是常驻的无效扫描。
func (s *Store) ListDueProjects(cutoff time.Time) ([]*model.Project, error) {
	rows, err := s.db.Query(`SELECT `+projectCols+` FROM projects
		WHERE (interval_min > 0 OR (cron_spec IS NOT NULL AND cron_spec <> '')) AND status <> 'running' AND (last_scan_at IS NULL OR last_scan_at <= ?)
		ORDER BY created_at DESC`, fmtTime(cutoff))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProject 删除项目及其关联数据（资产/事件/运行记录）。
// v6.6.1：四条 DELETE 包进单事务，中途失败整体回滚，不再留半删除状态。
func (s *Store) DeleteProject(id string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }() // Commit 成功后 Rollback 为 no-op
	for _, stmt := range []string{
		`DELETE FROM assets WHERE project_id=?`,
		`DELETE FROM asset_events WHERE project_id=?`,
		`DELETE FROM scan_runs WHERE project_id=?`,
		// v6.16.0: also purge per-project dictionaries + quota-cache settings keys
		// (previously orphaned rows/keys accumulated per deleted project).
		`DELETE FROM import_dicts WHERE project_id=?`,
		`DELETE FROM candidate_roots WHERE project_id=?`,
		`DELETE FROM settings WHERE key LIKE 'qt_cache_%_'||?`,
		`DELETE FROM projects WHERE id=?`,
	} {
		if _, err := tx.Exec(stmt, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpdateProjectStatusCAS 以 CAS 方式抢占扫描权：仅当状态非 running 时置为 running。
// 返回 true 表示抢占成功。
func (s *Store) UpdateProjectStatusCAS(id, from, to string) (bool, error) {
	res, err := s.db.Exec(`UPDATE projects SET status=?, updated_at=? WHERE id=? AND status=?`,
		to, fmtTime(time.Now()), id, from)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ResetStuckScans 启动时复位异常中断的扫描状态：程序崩溃/断电/panic 兜底失败
// 可能把项目卡在 running（CAS 抢占永远失败、无法再次扫描），scan_runs 也永远 running。
// v6.6.1：同时复位存量 'error' 状态（旧版本 fail 路径会把项目置 error 且无复位路径，
// 导致项目永久无法再扫描；新版本 fail 已直接置回 idle，本迁移只清历史残留）。
// 正常重启时库中无 running/error 状态，本操作为幂等空操作。返回复位的项目数。
func (s *Store) ResetStuckScans() (int, error) {
	now := fmtTime(time.Now())
	res, err := s.db.Exec(`UPDATE projects SET status='idle', updated_at=? WHERE status IN ('running','error')`, now)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_, _ = s.db.Exec(`UPDATE scan_runs SET status='error', finished_at=?, message='程序重启，扫描中断' WHERE status='running'`, now)
	return int(n), nil
}

// CountProjects 返回项目总数。
func (s *Store) CountProjects() (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM projects`).Scan(&n)
	return n, err
}

package store

import (
	"database/sql"
	"errors"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
)

// runCols 为 scan_runs 表通用列。
const runCols = `id,project_id,status,started_at,finished_at,total,added,removed,changed,message,progress,stage`

func scanRun(row interface{ Scan(...any) error }) (*model.ScanRun, error) {
	var r model.ScanRun
	var started, finished sql.NullString
	if err := row.Scan(&r.ID, &r.ProjectID, &r.Status, &started, &finished,
		&r.Total, &r.Added, &r.Removed, &r.Changed, &r.Message, &r.Progress, &r.Stage); err != nil {
		return nil, err
	}
	r.StartedAt = mustTime(started)
	if finished.Valid && finished.String != "" {
		if t, e := time.Parse(time.RFC3339, finished.String); e == nil {
			r.FinishedAt = &t
		}
	}
	return &r, nil
}

// CreateRun 创建一次扫描运行记录，返回自增 ID。
func (s *Store) CreateRun(projectID string) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO scan_runs(project_id,status,started_at,message) VALUES(?,?,?,?)`,
		projectID, "running", fmtTime(time.Now()), "")
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// FinishRun 结束扫描运行并写入统计。
func (s *Store) FinishRun(id int64, status, message string, total, added, removed, changed int) error {
	_, err := s.db.Exec(`UPDATE scan_runs SET status=?, finished_at=?, total=?, added=?, removed=?, changed=?, message=?,
		progress=CASE WHEN ?='done' THEN 100 ELSE progress END, stage='' WHERE id=?`,
		status, fmtTime(time.Now()), total, added, removed, changed, message, status, id)
	return err
}

// UpdateRunProgress 更新运行中的扫描进度（百分比 + 阶段描述）。
// 仅当 run 仍处于 running 状态时更新，避免与收尾写入竞争回退进度。
func (s *Store) UpdateRunProgress(id int64, progress int, stage string) error {
	_, err := s.db.Exec(`UPDATE scan_runs SET progress=?, stage=? WHERE id=? AND status='running'`,
		progress, stage, id)
	return err
}

// GetRun 查询单次运行记录。
func (s *Store) GetRun(id int64) (*model.ScanRun, error) {
	row := s.db.QueryRow(`SELECT `+runCols+` FROM scan_runs WHERE id=?`, id)
	r, err := scanRun(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return r, err
}

// ListRuns 分页列出项目的扫描运行记录。
func (s *Store) ListRuns(projectID string, limit int) ([]*model.ScanRun, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT `+runCols+` FROM scan_runs WHERE project_id=? ORDER BY id DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.ScanRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// InsertEvent 写入一条资产变动事件。
func (s *Store) InsertEvent(e *model.AssetEvent) error {
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now()
	}
	res, err := s.db.Exec(`INSERT INTO asset_events(project_id,run_id,type,asset_key,host,ip,port,detail,created_at) VALUES(?,?,?,?,?,?,?,?,?)`,
		e.ProjectID, e.RunID, e.Type, e.AssetKey, e.Host, e.IP, e.Port, e.Detail, fmtTime(e.CreatedAt))
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

// ListEvents 按项目分页列出变动事件，projectID 为空表示全部项目；
// eventType 非空时按事件类型过滤（first_seen/removed/changed/back）。
func (s *Store) ListEvents(projectID, eventType string, limit, offset int) ([]*model.AssetEvent, int, error) {
	conds := []string{"1=1"}
	args := []any{}
	if projectID != "" {
		conds = append(conds, "project_id=?")
		args = append(args, projectID)
	}
	if eventType != "" {
		conds = append(conds, "type=?")
		args = append(args, eventType)
	}
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	args = append(args, limit, offset)
	rows, err := s.db.Query(`SELECT id,project_id,run_id,type,asset_key,host,ip,port,detail,created_at FROM asset_events WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*model.AssetEvent
	for rows.Next() {
		var e model.AssetEvent
		var created sql.NullString
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.RunID, &e.Type, &e.AssetKey, &e.Host, &e.IP, &e.Port, &e.Detail, &created); err != nil {
			return nil, 0, err
		}
		e.CreatedAt = mustTime(created)
		out = append(out, &e)
	}
	return out, total, rows.Err()
}

// ListEventsByHost 拉取项目内指定域名（或纯 IP）的全部变动事件，id 倒序（域名详情弹窗用）。
// 兼容三类历史数据：① 新事件带 host 列；② 旧事件 host=''、域名是 asset_key 前缀（host|ip|port）；
// ③ 纯 IP 资产的旧事件 asset_key 以 "|ip|port" 开头（host 段为空）。
func (s *Store) ListEventsByHost(projectID, host string, limit int) ([]*model.AssetEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT id,project_id,run_id,type,asset_key,host,ip,port,detail,created_at FROM asset_events
		WHERE project_id=? AND (host=? OR (host='' AND (asset_key LIKE ? ESCAPE '\' OR asset_key LIKE ? ESCAPE '\')))
		ORDER BY id DESC LIMIT ?`, projectID, host, likeEscape(host)+"|%", likeEscape("|"+host+"|%"), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.AssetEvent
	for rows.Next() {
		var e model.AssetEvent
		var created sql.NullString
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.RunID, &e.Type, &e.AssetKey, &e.Host, &e.IP, &e.Port, &e.Detail, &created); err != nil {
			return nil, err
		}
		e.CreatedAt = mustTime(created)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// RecentEventsForProject 拉取项目最近 N 条事件（通知用）。
func (s *Store) RecentEventsForProject(projectID string, n int) ([]*model.AssetEvent, error) {
	rows, err := s.db.Query(`SELECT id,project_id,run_id,type,asset_key,detail,created_at FROM asset_events WHERE project_id=? ORDER BY id DESC LIMIT ?`, projectID, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.AssetEvent
	for rows.Next() {
		var e model.AssetEvent
		var created sql.NullString
		if err := rows.Scan(&e.ID, &e.ProjectID, &e.RunID, &e.Type, &e.AssetKey, &e.Detail, &created); err != nil {
			return nil, err
		}
		e.CreatedAt = mustTime(created)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// EventGroup 按域名聚合的事件组：一行一个域名，多 IP / 多端口合并展示。
type EventGroup struct {
	Host      string   `json:"host"`                // 域名
	ProjectID string   `json:"project_id"`          // 所属项目
	Types     []string `json:"types"`               // 组内出现过的事件类型（去重，最新在前）
	LastType  string   `json:"last_type"`           // 最近一次事件类型
	IPs       []string `json:"ips"`                 // 涉及 IP（去重）
	Ports     []int    `json:"ports"`               // 涉及端口（去重）
	Details   []string `json:"details"`             // 各事件详情原文
	Count     int      `json:"count"`               // 组内事件条数
	LastAt    string   `json:"last_at"`             // 最近一次事件时间（已格式化）
}

// groupHostExpr 域名分组表达式：新事件取 host 列；旧事件 host 为空时
// 回退解析 asset_key 首段（pan.baidu.com|1.2.3.4|80 → pan.baidu.com）。
// groupHostExpr 域名分组表达式：host 列。v6.17.1 起事件 host 列已在启动迁移中
// 从 asset_key 一次性回填（event_host_backfill_v1），不再需要 CASE 回退路径，
// 分组可走 (project_id, host, id) 覆盖索引（400k 事件全局分组 9.2s → 毫秒级）。
const groupHostExpr = `host`

// ListEventGroups 按项目+域名分组聚合事件：同一域名（同项目）一行，
// IP / 端口 / 详情合并为数组，按组内最近事件倒序分页。
// projectID 为空表示全部项目；eventType 非空时只统计该类型事件。
func (s *Store) ListEventGroups(projectID, eventType string, limit, offset int) ([]*EventGroup, int, error) {
	conds := []string{"1=1"}
	args := []any{}
	if projectID != "" {
		conds = append(conds, "project_id=?")
		args = append(args, projectID)
	}
	if eventType != "" {
		conds = append(conds, "type=?")
		args = append(args, eventType)
	}
	where := strings.Join(conds, " AND ")

	// 组总数（按 项目+域名 去重）。
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM (
		SELECT project_id, `+groupHostExpr+` g FROM asset_events WHERE `+where+` GROUP BY project_id, g
	)`, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 100
	}
	// 第一阶段：取本页的组键（按组内最近事件 id 倒序）。
	rows, err := s.db.Query(`SELECT project_id, `+groupHostExpr+`, MAX(id) FROM asset_events WHERE `+where+`
		GROUP BY project_id, `+groupHostExpr+` ORDER BY MAX(id) DESC LIMIT ? OFFSET ?`,
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	type groupKey struct{ proj, host string }
	var keys []groupKey
	for rows.Next() {
		var proj, host string
		var maxID int64
		if err := rows.Scan(&proj, &host, &maxID); err != nil {
			rows.Close()
			return nil, 0, err
		}
		keys = append(keys, groupKey{proj, host})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(keys) == 0 {
		return []*EventGroup{}, total, nil
	}

	// 第二阶段：按组键 OR 条件拉取这些组的全部事件行（组内按 id 倒序），内存组装。
	pairConds := make([]string, 0, len(keys))
	pairArgs := make([]any, 0, len(keys)*2)
	for _, k := range keys {
		pairConds = append(pairConds, "(project_id=? AND "+groupHostExpr+"=?)")
		pairArgs = append(pairArgs, k.proj, k.host)
	}
	args2 := append(append([]any{}, args...), pairArgs...)
	rows2, err := s.db.Query(`SELECT project_id, `+groupHostExpr+`, type, host, ip, port, asset_key, detail, created_at
		FROM asset_events WHERE `+where+` AND (`+strings.Join(pairConds, " OR ")+`) ORDER BY id DESC`, args2...)
	if err != nil {
		return nil, 0, err
	}
	defer rows2.Close()
	groups := make(map[groupKey]*EventGroup, len(keys))
	for rows2.Next() {
		var proj, gHost, typ, host, ip, key, detail, created string
		var port int
		if err := rows2.Scan(&proj, &gHost, &typ, &host, &ip, &port, &key, &detail, &created); err != nil {
			return nil, 0, err
		}
		gk := groupKey{proj, gHost}
		g := groups[gk]
		if g == nil {
			g = &EventGroup{Host: gHost, ProjectID: proj, LastType: typ, LastAt: fmtTime(mustTime(sql.NullString{String: created, Valid: true}))}
			groups[gk] = g
		}
		// 旧事件：host/ip/port 未分列，从 asset_key 解析补齐。
		dip, dport := ip, port
		if host == "" {
			_, dip, dport = parseLegacyAssetKey(key)
		}
		if dip != "" && !containsStr(g.IPs, dip) {
			g.IPs = append(g.IPs, dip)
		}
		if dport > 0 && !containsInt(g.Ports, dport) {
			g.Ports = append(g.Ports, dport)
		}
		if !containsStr(g.Types, typ) {
			g.Types = append(g.Types, typ)
		}
		if len(g.Details) < 20 { // 悬浮详情最多带 20 条，防止超大组拖累响应
			g.Details = append(g.Details, detail)
		}
		g.Count++
	}
	if err := rows2.Err(); err != nil {
		return nil, 0, err
	}
	out := make([]*EventGroup, 0, len(keys))
	for _, k := range keys {
		if g := groups[k]; g != nil {
			out = append(out, g)
		}
	}
	return out, total, nil
}

// CountEvents 统计满足条件的事件总条数（projectID 为空表示全部项目）。
func (s *Store) CountEvents(projectID string) (int, error) {
	if projectID == "" {
		var n int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events`).Scan(&n); err != nil {
			return 0, err
		}
		return n, nil
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE project_id=?`, projectID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// parseLegacyAssetKey 旧版事件 asset_key 解析（host|ip|port）。
// 新代码统一用 EventAssetKey 构造键（见下），本函数仅用于兼容历史数据的查询拆分。
func parseLegacyAssetKey(key string) (host, ip string, port int) {
	parts := strings.SplitN(key, "|", 3)
	if len(parts) >= 1 {
		host = parts[0]
	}
	if len(parts) >= 2 {
		ip = parts[1]
	}
	if len(parts) >= 3 {
		port, _ = strconv.Atoi(parts[2])
	}
	return
}

// EventAssetKey 变动事件 asset_key 的统一构造（host|ip|port 三段，与旧版格式一致）。
// v6.13.3：事件键此前散落三处手拼（engine/diff.go、store/del.go、store/run.go 的
// 解析对偶），键序约定（host 在前）只靠注释维系，收敛到单一函数防再漂移。
// 注意与资产库主键（host|port|ip|service，见 engine.assetStoreKey）是两套格式，不可混用。
func EventAssetKey(host, ip string, port int) string {
	return host + "|" + ip + "|" + strconv.Itoa(port)
}

// containsStr 切片包含判断（字符串）。
func containsStr(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// containsInt 切片包含判断（整数）。
func containsInt(list []int, v int) bool {
	for _, n := range list {
		if n == v {
			return true
		}
	}
	return false
}

// InsertEventsBatch 事务批量写入变动事件（大项目入库提速）。
// 单批分片 100 条（每条 9 参数 = 900，贴近 999 上限）。
func (s *Store) InsertEventsBatch(events []*model.AssetEvent) error {
	// v6.7.0：分片事务提交（每片 100 条）——缩短写锁持有时间，降低与并发扫描
	// 长事务互斥导致 SQLITE_BUSY 的概率；分片间失败即中止，已提交分片不回滚
	//（事件丢失属可容忍损耗，分片上限保护语义不变）。
	const chunk = 100
	for start := 0; start < len(events); start += chunk {
		end := start + chunk
		if end > len(events) {
			end = len(events)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if err := func() error {
			stmt, err := tx.Prepare(`INSERT INTO asset_events(project_id,run_id,type,asset_key,host,ip,port,detail,created_at) VALUES(?,?,?,?,?,?,?,?,?)`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, e := range events[start:end] {
				if e.CreatedAt.IsZero() {
					e.CreatedAt = time.Now()
				}
				if _, err := stmt.Exec(e.ProjectID, e.RunID, e.Type, e.AssetKey, e.Host, e.IP, e.Port, e.Detail, fmtTime(e.CreatedAt)); err != nil {
					return err
				}
			}
			return tx.Commit()
		}(); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return nil
}

// HasRecentEvent 项目内 withinDays 天内是否已存在同类型同资产键事件（v6.9.0 告警去重）。
// HasRecentEventWithin 分钟级变体（v6.17.0 事件抖动降噪用）。
func (s *Store) HasRecentEventWithin(projectID, eventType, assetKey string, within time.Duration) bool {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE project_id=? AND type=? AND asset_key=? AND created_at>=?`,
		projectID, eventType, assetKey, fmtTime(time.Now().Add(-within))).Scan(&cnt)
	return cnt > 0
}

func (s *Store) HasRecentEvent(projectID, eventType, assetKey string, withinDays int) bool {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE project_id=? AND type=? AND asset_key=? AND created_at>=?`,
		projectID, eventType, assetKey, fmtTime(time.Now().Add(-time.Duration(withinDays)*24*time.Hour))).Scan(&cnt)
	return cnt > 0
}

// CleanupNoiseFirstSeen 一次性清理历史 first_seen 噪音事件（v6.6.1 前键序错位 bug
// 导致每轮重扫把全部存量资产误报 first_seen，事件表按「同项目同资产键」保留了
// 每轮一条的重复）。口径：同 project_id+asset_key 仅保留最早一条 first_seen；
// 只处理 asset_key<>'' 的扫描事件（run_id=0 的手工导入汇总事件不带资产键，不参与）。
// 一次性：完成即写 settings 标记，后续调用幂等空操作。返回删除条数。
func (s *Store) CleanupNoiseFirstSeen() (int64, error) {
	if v, _ := s.GetSetting("noise_cleanup_done"); v == "1" {
		return 0, nil
	}
	res, err := s.db.Exec(`DELETE FROM asset_events WHERE type='first_seen' AND asset_key<>''
		AND id NOT IN (
			SELECT MIN(id) FROM asset_events
			WHERE type='first_seen' AND asset_key<>''
			GROUP BY project_id, asset_key
		)`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	_ = s.SetSetting("noise_cleanup_done", "1")
	return n, nil
}

// CleanupOldEvents 删除指定天数之前的变动事件（event_retention_days 设置的执行体）。
// days <= 0 时不做清理。返回删除条数。
func (s *Store) CleanupOldEvents(days int) (int64, error) {
	if days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().AddDate(0, 0, -days).Format("2006-01-02T00:00:00")
	res, err := s.db.Exec(`DELETE FROM asset_events WHERE created_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

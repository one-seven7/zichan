package store

import (
	"database/sql"
	"errors"
	"time"

	"zichan/internal/model"
)

// GetSetting 读取一个键值配置。
func (s *Store) GetSetting(key string) (string, error) {
	var v string
	err := s.db.QueryRow(`SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

// SetSetting 写入一个键值配置。
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, fmtTime(time.Now()))
	return err
}

// ListSettings 列出全部配置。
func (s *Store) ListSettings() ([]*model.Setting, error) {
	rows, err := s.db.Query(`SELECT key,value,updated_at FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Setting
	for rows.Next() {
		var st model.Setting
		var updated sql.NullString
		if err := rows.Scan(&st.Key, &st.Value, &updated); err != nil {
			return nil, err
		}
		st.UpdatedAt = mustTime(updated)
		out = append(out, &st)
	}
	return out, rows.Err()
}

// GetAllSettings 读取全部配置为 map（引擎侧按需取键）。
func (s *Store) GetAllSettings() (map[string]string, error) {
	rows, err := s.db.Query(`SELECT key,value FROM settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[k] = v
	}
	return m, rows.Err()
}

// DeleteSetting 删除一个配置（用于清理遗留键）。
func (s *Store) DeleteSetting(key string) error {
	_, err := s.db.Exec(`DELETE FROM settings WHERE key=?`, key)
	return err
}

// bumpStat 对指定日期的统计计数累加 delta。
func (s *Store) bumpStat(field string, delta int) error {
	if delta == 0 {
		return nil
	}
	date := time.Now().Format("2006-01-02")
	_, err := s.db.Exec(`INSERT INTO work_stats(date,`+field+`) VALUES(?,?)
		ON CONFLICT(date) DO UPDATE SET `+field+`=`+field+`+excluded.`+field,
		date, delta)
	return err
}

// BumpScans 累加扫描次数。
func (s *Store) BumpScans(n int) error { return s.bumpStat("scans", n) }

// BumpAssets 累加资产数。
func (s *Store) BumpAssets(n int) error { return s.bumpStat("assets", n) }

// BumpEvents 累加事件数。
func (s *Store) BumpEvents(n int) error { return s.bumpStat("events", n) }

// BumpToolCalls 累加外部工具/平台调用次数。
func (s *Store) BumpToolCalls(n int) error { return s.bumpStat("tool_calls", n) }

// WorkStats 最近 N 天的统计数据（缺日期补零）。
func (s *Store) WorkStats(days int) ([]*model.WorkStat, error) {
	if days <= 0 {
		days = 14
	}
	rows, err := s.db.Query(`SELECT date,scans,assets,events,tool_calls FROM work_stats ORDER BY date DESC LIMIT ?`, days)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]*model.WorkStat{}
	var order []string
	for rows.Next() {
		var w model.WorkStat
		if err := rows.Scan(&w.Date, &w.Scans, &w.Assets, &w.Events, &w.ToolCalls); err != nil {
			return nil, err
		}
		m[w.Date] = &w
		order = append(order, w.Date)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// 补齐最近 N 天为 0 的日期。
	var out []*model.WorkStat
	today := time.Now()
	for i := 0; i < days; i++ {
		d := today.AddDate(0, 0, -i).Format("2006-01-02")
		if w, ok := m[d]; ok {
			out = append(out, w)
		} else {
			out = append(out, &model.WorkStat{Date: d})
		}
	}
	return out, nil
}

// Dashboard 汇总仪表盘数据。
// 统计口径统一为「域名」：ActiveAssets/ActiveHosts 为在线去重域名数（不含纯端口/IP 行），
// TodayEvents 为当日变动事件条数，TopHosts 按根域统计去重域名数。
type Dashboard struct {
	Projects      int              `json:"projects"`
	ActiveAssets  int              `json:"active_assets"` // 在线资产（口径：去重域名数，兼容旧字段名）
	ActiveHosts   int              `json:"active_hosts"`  // 在线域名数（与 active_assets 同值，语义明确的新字段）
	TodayEvents   int              `json:"today_events"`
	TodayScans    int              `json:"today_scans"`
	TopHosts      []HostCount         `json:"top_hosts"`
	RecentEvents  []*model.AssetEvent `json:"recent_events"`           // 逐条明细（兼容保留）
	RecentGroups  []*EventGroup       `json:"recent_event_groups"`     // 按域名聚合（前端展示用）
	RunningNow    []string            `json:"running_now"`             // 正在扫描的项目名
	WorkStats     []*model.WorkStat   `json:"work_stats"`
}

// HostCount 主域名资产计数。
type HostCount struct {
	Root  string `json:"root"`
	Count int    `json:"count"`
}

// GetDashboard 读取仪表盘数据。
func (s *Store) GetDashboard() (*Dashboard, error) {
	// v6.17.1: 5s TTL 缓存——仪表盘聚合在 15 万资产 + 40 万事件上原本 5.7s，
	// 索引后仍需数百毫秒；自动刷新与连续点击直接命中缓存。
	s.dashMu.Lock()
	if s.dashAt.After(time.Now().Add(-5 * time.Second)) && s.dashData != nil {
		d := s.dashData
		s.dashMu.Unlock()
		return d, nil
	}
	s.dashMu.Unlock()

	d := &Dashboard{TopHosts: []HostCount{}, RunningNow: []string{}}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM projects`).Scan(&d.Projects); err != nil {
		return nil, err
	}
	// v6.17.1: 走部分覆盖索引 idx_assets_active_root_host（原为全表扫）。
	if err := s.db.QueryRow(`SELECT COUNT(DISTINCT host) FROM assets WHERE removed_at IS NULL AND root<>'' AND host<>''`).Scan(&d.ActiveAssets); err != nil {
		return nil, err
	}
	// 仪表盘口径统一为「域名数」：在线资产 = 在线去重域名数，Top 目标 = 根域下去重域名数。
	d.ActiveHosts = d.ActiveAssets
	today := time.Now().Format("2006-01-02")
	// v6.17.1: LIKE 全表扫 → 范围比较，走 idx_events_created。
	tomorrow := time.Now().AddDate(0, 0, 1).Format("2006-01-02")
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE created_at>=? AND created_at<?`, today+"T00:00:00", tomorrow+"T00:00:00").Scan(&d.TodayEvents)
	_ = s.db.QueryRow(`SELECT IFNULL(SUM(scans),0) FROM work_stats WHERE date=?`, today).Scan(&d.TodayScans)
	rows, err := s.db.Query(`SELECT root, COUNT(DISTINCT host) c FROM assets WHERE removed_at IS NULL AND root<>'' AND host<>'' GROUP BY root ORDER BY c DESC LIMIT 10`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var hc HostCount
		if err := rows.Scan(&hc.Root, &hc.Count); err != nil {
			rows.Close()
			return nil, err
		}
		d.TopHosts = append(d.TopHosts, hc)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	events, _, err := s.ListEvents("", "", 10, 0)
	if err != nil {
		return nil, err
	}
	if events == nil {
		events = []*model.AssetEvent{}
	}
	d.RecentEvents = events
	groups, _, err := s.ListEventGroups("", "", 10, 0)
	if err != nil {
		return nil, err
	}
	d.RecentGroups = groups
	stats, err := s.WorkStats(14)
	if err != nil {
		return nil, err
	}
	d.WorkStats = stats
	projs, err := s.ListProjects()
	if err != nil {
		return nil, err
	}
	for _, p := range projs {
		if p.Status == "running" {
			d.RunningNow = append(d.RunningNow, p.Name)
		}
	}
	// v6.17.1: fill the 5s TTL cache before returning.
	s.dashMu.Lock()
	s.dashAt = time.Now()
	s.dashData = d
	s.dashMu.Unlock()
	return d, nil
}

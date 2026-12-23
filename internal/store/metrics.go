// metrics.go —— Prometheus /metrics 指标数据（v6.17.0）。
// scrape 时点查询（轻量 COUNT/GROUP BY），纯 Go 暴露格式，无第三方库。

package store

import "fmt"

// MetricsCounts /metrics 所需的计数集。
type MetricsCounts struct {
	ProjectsTotal int
	ScansRunning  int
	AssetsActive  int
	AssetsRemoved int
	EventsTotal   int
	RunsByStatus  map[string]int // status -> count
	ProjectActive map[string]int // project_id -> active assets
	ProjectNames  map[string]string
}

// GetMetricsCounts 汇集 /metrics 指标（单次 scrape 全量查询）。
func (s *Store) GetMetricsCounts() (*MetricsCounts, error) {
	m := &MetricsCounts{
		RunsByStatus:  map[string]int{},
		ProjectActive: map[string]int{},
		ProjectNames:  map[string]string{},
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM projects`).Scan(&m.ProjectsTotal); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM projects WHERE status='running'`).Scan(&m.ScansRunning); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE removed_at IS NULL`).Scan(&m.AssetsActive); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE removed_at IS NOT NULL`).Scan(&m.AssetsRemoved); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events`).Scan(&m.EventsTotal); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM scan_runs GROUP BY status`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			rows.Close()
			return nil, err
		}
		m.RunsByStatus[st] = n
	}
	rows.Close()
	rows, err = s.db.Query(`SELECT project_id, COUNT(*) FROM assets WHERE removed_at IS NULL GROUP BY project_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var pid string
		var n int
		if err := rows.Scan(&pid, &n); err != nil {
			return nil, err
		}
		m.ProjectActive[pid] = n
	}
	prows, err := s.db.Query(`SELECT id, name FROM projects`)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var id, name string
		if err := prows.Scan(&id, &name); err != nil {
			return nil, err
		}
		m.ProjectNames[id] = name
	}
	return m, nil
}

// FormatProm 渲染 Prometheus 文本暴露格式。
func (m *MetricsCounts) FormatProm() string {
	var b []byte
	add := func(line string) { b = append(b, line...) }
	add("# HELP zichan_projects_total 项目总数。\n# TYPE zichan_projects_total gauge\n")
	add(fmt.Sprintf("zichan_projects_total %d\n", m.ProjectsTotal))
	add("# HELP zichan_scans_running 正在运行中的扫描数。\n# TYPE zichan_scans_running gauge\n")
	add(fmt.Sprintf("zichan_scans_running %d\n", m.ScansRunning))
	add("# HELP zichan_assets_active 在线资产数（未下线）。\n# TYPE zichan_assets_active gauge\n")
	add(fmt.Sprintf("zichan_assets_active %d\n", m.AssetsActive))
	add("# HELP zichan_assets_removed 已下线资产数。\n# TYPE zichan_assets_removed gauge\n")
	add(fmt.Sprintf("zichan_assets_removed %d\n", m.AssetsRemoved))
	add("# HELP zichan_events_total 事件总数。\n# TYPE zichan_events_total counter\n")
	add(fmt.Sprintf("zichan_events_total %d\n", m.EventsTotal))
	add("# HELP zichan_scan_runs_total 扫描运行总数（按状态）。\n# TYPE zichan_scan_runs_total counter\n")
	for _, st := range []string{"done", "error", "running"} {
		if n, ok := m.RunsByStatus[st]; ok {
			add(fmt.Sprintf("zichan_scan_runs_total{status=%q} %d\n", st, n))
		}
	}
	add("# HELP zichan_project_assets_active 各项目在线资产数。\n# TYPE zichan_project_assets_active gauge\n")
	for pid, n := range m.ProjectActive {
		name := m.ProjectNames[pid]
		if name == "" {
			name = pid
		}
		add(fmt.Sprintf("zichan_project_assets_active{project=%q} %d\n", name, n))
	}
	return string(b)
}

// Package store 基于 SQLite（modernc.org/sqlite 纯 Go 驱动）实现持久化层。
package store

import (
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // 纯 Go SQLite 驱动
)

// schema 为数据库建表语句，幂等执行。
var schema = []string{
	`CREATE TABLE IF NOT EXISTS projects (
		id           TEXT PRIMARY KEY,
		name         TEXT NOT NULL UNIQUE,
		remark       TEXT DEFAULT '',
		targets_raw  TEXT DEFAULT '',
		sources_json TEXT DEFAULT '[]',
		interval_min INTEGER DEFAULT 0,
		cron_spec    TEXT DEFAULT '',
		status       TEXT DEFAULT 'idle',
		last_scan_at TEXT,
		created_at   TEXT NOT NULL,
		updated_at   TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS assets (
		id           INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id   TEXT NOT NULL,
		root         TEXT DEFAULT '',
		host         TEXT DEFAULT '',
		ip           TEXT DEFAULT '',
		port         INTEGER DEFAULT 0,
		service      TEXT DEFAULT '',
		scheme       TEXT DEFAULT '',
		title        TEXT DEFAULT '',
		server       TEXT DEFAULT '',
		status_code  INTEGER DEFAULT 0,
		cdn          INTEGER DEFAULT 0,
		source       TEXT DEFAULT '',
		extra        TEXT DEFAULT '',
		first_seen_at TEXT NOT NULL,
		last_seen_at  TEXT NOT NULL,
		removed_at    TEXT,
		fingerprint   TEXT DEFAULT '',
		screenshot    TEXT DEFAULT '',
		leaks         TEXT DEFAULT '',
		tags          TEXT DEFAULT '',
		note          TEXT DEFAULT ''
	)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS uk_assets ON assets(project_id, host, ip, port, service)`,
	`CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id)`,
	`CREATE INDEX IF NOT EXISTS idx_assets_root ON assets(project_id, root)`,
	`CREATE TABLE IF NOT EXISTS scan_runs (
		id          INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id  TEXT NOT NULL,
		status      TEXT DEFAULT 'running',
		started_at  TEXT NOT NULL,
		finished_at TEXT,
		total       INTEGER DEFAULT 0,
		added       INTEGER DEFAULT 0,
		removed     INTEGER DEFAULT 0,
		changed     INTEGER DEFAULT 0,
		message     TEXT DEFAULT '',
		progress    INTEGER DEFAULT 0,
		stage       TEXT DEFAULT ''
	)`,
	`CREATE INDEX IF NOT EXISTS idx_runs_project ON scan_runs(project_id)`,
	`CREATE TABLE IF NOT EXISTS asset_tech (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		asset_id   INTEGER NOT NULL,
		tech       TEXT NOT NULL,
		version    TEXT DEFAULT ''
	)`,
	`CREATE TABLE IF NOT EXISTS site_urls (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		host       TEXT DEFAULT '',
		url        TEXT NOT NULL,
		title      TEXT DEFAULT '',
		status     INTEGER DEFAULT 0,
		source     TEXT DEFAULT 'crawl',
		first_seen TEXT NOT NULL,
		last_seen  TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS asset_snapshots (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		label      TEXT DEFAULT '',
		payload    TEXT DEFAULT '',
		created_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS candidate_roots (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		root       TEXT NOT NULL,
		source     TEXT DEFAULT '',
		confidence TEXT DEFAULT '',
		status     TEXT DEFAULT 'pending',
		created_at TEXT NOT NULL,
		UNIQUE(project_id, root)
	)`,
	`CREATE TABLE IF NOT EXISTS asset_events (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		run_id     INTEGER DEFAULT 0,
		type       TEXT NOT NULL,
		asset_key  TEXT DEFAULT '',
		detail     TEXT DEFAULT '',
		created_at TEXT NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS idx_events_project ON asset_events(project_id, created_at)`,
	`CREATE TABLE IF NOT EXISTS settings (
		key        TEXT PRIMARY KEY,
		value      TEXT DEFAULT '',
		updated_at TEXT NOT NULL
	)`,
	`CREATE TABLE IF NOT EXISTS work_stats (
		date       TEXT PRIMARY KEY,
		scans      INTEGER DEFAULT 0,
		assets     INTEGER DEFAULT 0,
		events     INTEGER DEFAULT 0,
		tool_calls INTEGER DEFAULT 0
	)`,
	// v6.5 导入字典：每个项目独立维护一份「导入资产子域前缀」字典，
	// 重扫时与内置字典合并参与 dnsbrute（先内置后自定义，收集阶段统一去重）。
	`CREATE TABLE IF NOT EXISTS import_dicts (
		id         INTEGER PRIMARY KEY AUTOINCREMENT,
		project_id TEXT NOT NULL,
		word       TEXT NOT NULL,
		created_at TEXT NOT NULL,
		UNIQUE(project_id, word)
	)`,
	`CREATE INDEX IF NOT EXISTS idx_import_dicts_project ON import_dicts(project_id)`,
}

// columnMigrations 增量加列迁移（幂等：已存在则跳过，保证重启安全）。
var columnMigrations = []struct {
	table  string
	column string
	ddl    string
}{
	{"projects", "cron_spec", `ALTER TABLE projects ADD COLUMN cron_spec TEXT DEFAULT ''`},
	{"assets", "last_change_type", `ALTER TABLE assets ADD COLUMN last_change_type TEXT DEFAULT ''`},
	{"asset_events", "host", `ALTER TABLE asset_events ADD COLUMN host TEXT DEFAULT ''`},
	{"asset_events", "ip", `ALTER TABLE asset_events ADD COLUMN ip TEXT DEFAULT ''`},
	{"asset_events", "port", `ALTER TABLE asset_events ADD COLUMN port INTEGER DEFAULT 0`},
	{"assets", "fingerprint", `ALTER TABLE assets ADD COLUMN fingerprint TEXT DEFAULT ''`},
	{"assets", "screenshot", `ALTER TABLE assets ADD COLUMN screenshot TEXT DEFAULT ''`},
	{"assets", "leaks", `ALTER TABLE assets ADD COLUMN leaks TEXT DEFAULT ''`},
	{"assets", "tags", `ALTER TABLE assets ADD COLUMN tags TEXT DEFAULT ''`},
	{"assets", "note", `ALTER TABLE assets ADD COLUMN note TEXT DEFAULT ''`},
	{"scan_runs", "progress", `ALTER TABLE scan_runs ADD COLUMN progress INTEGER DEFAULT 0`},
	{"scan_runs", "stage", `ALTER TABLE scan_runs ADD COLUMN stage TEXT DEFAULT ''`},
	// v6.7.0 资产增强采集：技术栈指纹 / TLS 证书 / 高危暴露面
	{"assets", "tech", `ALTER TABLE assets ADD COLUMN tech TEXT DEFAULT ''`},
	{"assets", "tls_issuer", `ALTER TABLE assets ADD COLUMN tls_issuer TEXT DEFAULT ''`},
	{"assets", "tls_not_after", `ALTER TABLE assets ADD COLUMN tls_not_after TEXT DEFAULT ''`},
	{"assets", "exposure", `ALTER TABLE assets ADD COLUMN exposure TEXT DEFAULT ''`},
	{"assets", "body_hash", `ALTER TABLE assets ADD COLUMN body_hash TEXT DEFAULT ''`},
	{"assets", "origin_ip", `ALTER TABLE assets ADD COLUMN origin_ip TEXT DEFAULT ''`},
	{"assets", "origin_confidence", `ALTER TABLE assets ADD COLUMN origin_confidence TEXT DEFAULT ''`},
	{"assets", "origin_evidence", `ALTER TABLE assets ADD COLUMN origin_evidence TEXT DEFAULT ''`},
}

// postSchema 依赖「加列迁移新增列」的 DDL，必须在 migrateColumns 之后执行——
// 旧库升级路径中 tags 等列由迁移补齐，若索引先于加列执行会报 no such column（P34）。
var postSchema = []string{
	`CREATE INDEX IF NOT EXISTS idx_assets_tags ON assets(project_id, tags)`,
	// v6.16.0: hot-path indexes - ListAssets sorts by last_seen_at on every page,
	// HasRecentEvent scans the project's event window once per qualifying asset.
	`CREATE INDEX IF NOT EXISTS idx_assets_proj_active ON assets(project_id, removed_at, last_seen_at)`,
	`CREATE INDEX IF NOT EXISTS idx_events_proj_key ON asset_events(project_id, type, asset_key)`,
	// v6.17.1: dashboard / events-page hot paths - GetDashboard ran two full-table
	// scans over active assets + a full LIKE scan over the whole events table;
	// ListEventGroups GROUP BYs the whole events table (9.2s @ 400k events).
	`CREATE INDEX IF NOT EXISTS idx_assets_active_root_host ON assets(root, host) WHERE removed_at IS NULL AND root<>'' AND host<>''`,
	`CREATE INDEX IF NOT EXISTS idx_events_created ON asset_events(created_at)`,
	`CREATE INDEX IF NOT EXISTS idx_events_proj_host_id ON asset_events(project_id, host, id)`,
	`CREATE UNIQUE INDEX IF NOT EXISTS uq_site_urls ON site_urls(project_id, url)`,
	`CREATE INDEX IF NOT EXISTS idx_tech ON asset_tech(tech, project_id)`,
}

// Store 封装数据库连接与所有持久化操作。
type Store struct {
	db *sql.DB
	// v6.17.1: dashboard 5s TTL cache (dashMu guards dashAt/dashData).
	dashMu   sync.Mutex
	dashAt   time.Time
	dashData *Dashboard
}

// Open 打开（必要时创建）数据库并完成 schema 迁移。
// dsn 形如文件路径；自动附加 WAL / busy_timeout / cache_size / synchronous pragma：
// - WAL：单写多读，避免读写互斥；
// - busy_timeout：并发写等待，规避 database is locked；
// - cache_size(-20000)：页缓存提到 20MB（默认 2MB），高频扫描减少磁盘 IO；
// - synchronous(NORMAL)：WAL 模式下的安全与性能平衡点（FULL 每次提交刷盘，Normal 只在 checkpoint 刷）。
func Open(path string) (*Store, error) {
	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=cache_size(-20000)&_pragma=synchronous(1)",
		strings.ReplaceAll(path, `\`, `/`))
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("打开数据库失败: %w", err)
	}
	// SQLite 单写多读：限制写连接，避免 database is locked。
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(4)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// migrate 幂等执行建表语句 → 带守卫的加列迁移 → 依赖新列的索引（postSchema）。
// 顺序不可乱：新库建表自带全部列，旧库要等 migrateColumns 补列后才能建相关索引。
func (s *Store) migrate() error {
	for _, stmt := range schema {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("执行 schema 失败: %w (stmt=%s)", err, trunc(stmt, 80))
		}
	}
	if err := s.migrateColumns(); err != nil {
		return err
	}
	for _, stmt := range postSchema {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("执行 post schema 失败: %w (stmt=%s)", err, trunc(stmt, 80))
		}
	}
	if err := s.backfillEventHosts(); err != nil {
		return err
	}
	if err := s.backfillAssetTech(); err != nil {
		return err
	}
	// v6.17.1: 让规划器认识新索引（ANALYZE 只更新统计，不动数据）。
	if _, err := s.db.Exec(`ANALYZE`); err != nil {
		return fmt.Errorf("ANALYZE 失败: %w", err)
	}
	return nil
}

// backfillEventHosts 一次性回填：把旧事件的 host 列从 asset_key 补齐
// （groupHostExpr 的 CASE 回退路径随之退役，事件分组可走 (project_id, host, id)
// 覆盖索引——400k 事件的全局分组 9.2s → 索引序扫描）。settings 键幂等。
func (s *Store) backfillEventHosts() error {
	if v, _ := s.GetSetting("event_host_backfill_v1"); v == "1" {
		return nil
	}
	if _, err := s.db.Exec(`UPDATE asset_events SET host =
		CASE WHEN instr(asset_key,'|')>0 THEN substr(asset_key,1,instr(asset_key,'|')-1)
		ELSE asset_key END
		WHERE host='' AND asset_key<>''`); err != nil {
		return fmt.Errorf("回填事件 host 列失败: %w", err)
	}
	return s.SetSetting("event_host_backfill_v1", "1")
}

// migrateColumns 增量加列（列已存在时跳过，重复重启安全）。
func (s *Store) migrateColumns() error {
	for _, m := range columnMigrations {
		ok, err := s.columnExists(m.table, m.column)
		if err != nil {
			return fmt.Errorf("检查列是否存在失败: %w (%s.%s)", err, m.table, m.column)
		}
		if ok {
			continue
		}
		if _, err := s.db.Exec(m.ddl); err != nil {
			return fmt.Errorf("加列迁移失败: %w (%s)", err, m.ddl)
		}
	}
	return nil
}

// columnExists 检查表是否已有某列（PRAGMA table_info）。
func (s *Store) columnExists(table, col string) (bool, error) {
	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notNull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if name == col {
			return true, nil
		}
	}
	return false, rows.Err()
}

// Close 关闭数据库连接。
func (s *Store) Close() error { return s.db.Close() }

// DB 暴露底层连接，供统计模块等复用。
func (s *Store) DB() *sql.DB { return s.db }

// trunc 截断字符串用于错误信息。
func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// VacuumInto 在线备份到指定路径（SQLite VACUUM INTO，天然一致性与压缩）。
// v6.12.0 每日自动备份用。
func (s *Store) VacuumInto(path string) error {
	_, err := s.db.Exec(`VACUUM INTO ?`, path)
	return err
}

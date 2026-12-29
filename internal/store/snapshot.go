// snapshot.go —— 资产快照与任意两时点对比（v6.17.0）。
// 表：asset_snapshots(id, project_id, label, payload, created_at)，payload 为
// 全量资产 JSON（含已下线行，保证对比完整）。每项目默认保留最近 20 份，超出
// 自动淘汰最旧。对比键复用唯一索引口径 (host|ip|port|service)，避免键序错位。

package store

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"zichan/internal/model"
)

// SnapshotAsset 快照对比结果里的精简资产行（避免全量字段撑爆响应）。
type SnapshotAsset struct {
	Root       string `json:"root"`
	Host       string `json:"host"`
	IP         string `json:"ip"`
	Port       int    `json:"port"`
	Service    string `json:"service"`
	Scheme     string `json:"scheme"`
	Title      string `json:"title"`
	Server     string `json:"server"`
	StatusCode int    `json:"status_code"`
	Source     string `json:"source"`
}

// SnapshotDiffResult 两份快照的对比结果（from=旧、to=新）。
type SnapshotDiffResult struct {
	From    SnapshotMeta     `json:"from"`
	To      SnapshotMeta     `json:"to"`
	Added   []SnapshotAsset  `json:"added"`
	Removed []SnapshotAsset  `json:"removed"`
	Changed []SnapshotChange `json:"changed"`
}

// SnapshotChange 同键资产发生变化的对照行。
type SnapshotChange struct {
	From SnapshotAsset `json:"from"`
	To   SnapshotAsset `json:"to"`
}

// SnapshotMeta 快照元信息（列表/对比头）。
type SnapshotMeta struct {
	ID        int64  `json:"id"`
	Label     string `json:"label"`
	CreatedAt string `json:"created_at"`
}

// snapKey 快照对比键：与 uk_assets 唯一索引口径一致（host|ip|port|service）。
func snapKey(a SnapshotAsset) string {
	return a.Host + "|" + a.IP + "|" + fmt.Sprint(a.Port) + "|" + a.Service
}

// CreateSnapshot 捕获项目当前全量资产为一份快照（含已下线行），超出保留上限
// 时自动淘汰最旧。
func (s *Store) CreateSnapshot(projectID, label string) (int64, error) {
	assets, _, err := s.ListAssets(projectID, "", "", "", "", false, 100000, 0)
	if err != nil {
		return 0, err
	}
	rows := make([]SnapshotAsset, 0, len(assets))
	for _, a := range assets {
		rows = append(rows, SnapshotAsset{
			Root: a.Root, Host: a.Host, IP: a.IP, Port: a.Port,
			Service: a.Service, Scheme: a.Scheme, Title: a.Title,
			Server: a.Server, StatusCode: a.StatusCode, Source: a.Source,
		})
	}
	payload, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	if strings.TrimSpace(label) == "" {
		label = time.Now().Format("2006-01-02 15:04")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	res, err := tx.Exec(`INSERT INTO asset_snapshots(project_id,label,payload,created_at) VALUES(?,?,?,?)`,
		projectID, strings.TrimSpace(label), string(payload), fmtTime(time.Now()))
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	// 保留最近 20 份：删除当前项目更早的快照。
	if _, err := tx.Exec(`DELETE FROM asset_snapshots WHERE project_id=? AND id NOT IN (
		SELECT id FROM asset_snapshots WHERE project_id=? ORDER BY id DESC LIMIT 20)`,
		projectID, projectID); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	return id, nil
}

// ListSnapshots 项目快照列表（不含 payload，按新→旧）。
func (s *Store) ListSnapshots(projectID string) ([]SnapshotMeta, error) {
	rows, err := s.db.Query(`SELECT id,label,created_at FROM asset_snapshots WHERE project_id=? ORDER BY id DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SnapshotMeta{}
	for rows.Next() {
		var m SnapshotMeta
		if err := rows.Scan(&m.ID, &m.Label, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteSnapshot 删除单份快照。
func (s *Store) DeleteSnapshot(projectID string, id int64) error {
	_, err := s.db.Exec(`DELETE FROM asset_snapshots WHERE project_id=? AND id=?`, projectID, id)
	return err
}

// getSnapshotPayload 读取一份快照的资产行（解析失败返回错误）。
func (s *Store) getSnapshotPayload(projectID string, id int64) (SnapshotMeta, []SnapshotAsset, error) {
	var m SnapshotMeta
	var payload string
	err := s.db.QueryRow(`SELECT id,label,created_at,payload FROM asset_snapshots WHERE project_id=? AND id=?`,
		projectID, id).Scan(&m.ID, &m.Label, &m.CreatedAt, &payload)
	if err != nil {
		return m, nil, err
	}
	var rows []SnapshotAsset
	if err := json.Unmarshal([]byte(payload), &rows); err != nil {
		return m, nil, fmt.Errorf("快照数据损坏: %w", err)
	}
	return m, rows, nil
}

// DiffSnapshots 对比同项目两份快照：from=旧时点、to=新时点。
// added = 新时点新增；removed = 旧时点存在、新时点消失；changed = 同键但
// 指纹字段（scheme/title/server/status_code）发生变化。
func (s *Store) DiffSnapshots(projectID string, fromID, toID int64) (*SnapshotDiffResult, error) {
	fm, fromRows, err := s.getSnapshotPayload(projectID, fromID)
	if err != nil {
		return nil, fmt.Errorf("旧快照读取失败: %w", err)
	}
	tm, toRows, err := s.getSnapshotPayload(projectID, toID)
	if err != nil {
		return nil, fmt.Errorf("新快照读取失败: %w", err)
	}
	fromIdx := map[string]SnapshotAsset{}
	for _, a := range fromRows {
		fromIdx[snapKey(a)] = a
	}
	toIdx := map[string]SnapshotAsset{}
	for _, a := range toRows {
		toIdx[snapKey(a)] = a
	}
	res := &SnapshotDiffResult{From: fm, To: tm}
	for _, a := range toRows {
		old, ok := fromIdx[snapKey(a)]
		if !ok {
			res.Added = append(res.Added, a)
			continue
		}
		if old.Scheme != a.Scheme || old.Title != a.Title || old.Server != a.Server || old.StatusCode != a.StatusCode {
			res.Changed = append(res.Changed, SnapshotChange{From: old, To: a})
		}
	}
	for _, a := range fromRows {
		if _, ok := toIdx[snapKey(a)]; !ok {
			res.Removed = append(res.Removed, a)
		}
	}
	return res, nil
}

// model import guard: ListAssets returns []*model.Asset.
var _ = model.Asset{}

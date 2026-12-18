// Package store - del.go 手动删除资产：把不属于本项目的扫描结果（域名 / 纯 IP）
// 从项目中移除。资产行物理删除，同时写入 manual 事件（事件流可追溯）、
// 事件按 host 级联删除（详情/聚合视图不再出现已删资产）。
package store

import (
	"strconv"
	"strings"

	"zichan/internal/model"
)

// DeleteAssetsByHost 物理删除项目内指定域名（或纯 IP 资产的 IP）的全部资产行，
// 返回删除前的资产明细（供写事件取 host/ip/port）与实际删除行数。
// 只删 project_id 命中范围：其他项目同名域名不受影响。
func (s *Store) DeleteAssetsByHost(projectID, host string) ([]*model.Asset, int64, error) {
	rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND (host=? OR (host='' AND ip=?))`,
		projectID, host, host)
	if err != nil {
		return nil, 0, err
	}
	var assets []*model.Asset
	for rows.Next() {
		a, e := scanAsset(rows)
		if e != nil {
			rows.Close()
			return nil, 0, e
		}
		assets = append(assets, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(assets) == 0 {
		return nil, 0, ErrNotFound
	}
	res, err := s.db.Exec(`DELETE FROM assets WHERE project_id=? AND (host=? OR (host='' AND ip=?))`,
		projectID, host, host)
	if err != nil {
		return nil, 0, err
	}
	n, _ := res.RowsAffected()
	return assets, n, nil
}

// likeEscape 转义 LIKE 模式中的通配符（配合 ESCAPE '\' 使用）：域名中的下划线
// （_dmarc.example.com 等 DNS TXT 形态）或百分号不再被当通配符误匹配/误删。
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// DeleteEventsByHost 删除项目内指定域名（或纯 IP）关联的全部变动事件，
// 口径与 ListEventsByHost 一致，三类全兼容：
// ① 新事件 host 列命中；② 旧事件 asset_key 前缀 "host|ip|port"（host 在前）；
// ③ 纯 IP 事件 asset_key 以 "|ip|port" 开头（host 为空，host 参数=IP）。
// 返回删除条数。删除后事件详情弹窗与按域名聚合视图不再出现该资产。
func (s *Store) DeleteEventsByHost(projectID, host string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM asset_events WHERE project_id=? AND
		(host=? OR asset_key LIKE ? ESCAPE '\' OR (host='' AND asset_key LIKE ? ESCAPE '\'))`,
		projectID, host, likeEscape(host)+"|%", likeEscape("|"+host+"|%"))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// RecordManualDelete 执行手动删除的完整落库流程：
// ① 删资产行 → ② 删关联事件 → ③ 写 manual 删除事件（含统计明细，复用 run.go 的 InsertEventsBatch）。
// 事件写入失败不影响删除结果（资产已删、事件删除已生效），错误原样返回由调用方提示。
func (s *Store) RecordManualDelete(projectID, projectName, host, reason string) (assets []*model.Asset, deletedAssets, deletedEvents int64, err error) {
	assets, deletedAssets, err = s.DeleteAssetsByHost(projectID, host)
	if err != nil {
		return nil, 0, 0, err
	}
	if deletedEvents, err = s.DeleteEventsByHost(projectID, host); err != nil {
		return assets, deletedAssets, 0, err
	}
	// 汇总删除明细（端口列表 + 是否含已下线），写一条 manual 事件留痕。
	ports := []int{}
	hadRemoved := false
	var ipSample string
	for _, a := range assets {
		if a.Port > 0 {
			ports = append(ports, a.Port)
		}
		if a.RemovedAt != nil {
			hadRemoved = true
		}
		if ipSample == "" && a.IP != "" {
			ipSample = a.IP
		}
	}
	detail := "手动删除资产 " + host + "（" + strconv.FormatInt(deletedAssets, 10) + " 条记录"
	if len(ports) > 0 {
		detail += "，端口 " + strconv.Itoa(ports[0])
		if len(ports) > 1 {
			detail += " 等 " + strconv.Itoa(len(ports)) + " 个"
		}
	}
	if hadRemoved {
		detail += "，含已下线记录"
	}
	detail += "，项目 " + projectName + "）"
	if reason = strings.TrimSpace(reason); reason != "" {
		detail += "：" + reason
	}
	// 删除动作本身也作为一条变动事件写入事件流（仪表盘「今日变动」随之可见）。
	ev := &model.AssetEvent{
		ProjectID: projectID,
		RunID:     0, // 非扫描产生，无 run
		Type:      "manual",
		AssetKey:  EventAssetKey(host, ipSample, 0),
		Host:      host,
		IP:        ipSample,
		Detail:    detail,
	}
	if err = s.InsertEventsBatch([]*model.AssetEvent{ev}); err != nil {
		return assets, deletedAssets, deletedEvents, err
	}
	return assets, deletedAssets, deletedEvents, nil
}

package store

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
)

// assetCols 为 assets 表通用列。
const assetCols = `id,project_id,root,host,ip,port,service,scheme,title,server,status_code,cdn,source,extra,first_seen_at,last_seen_at,removed_at,last_change_type,fingerprint,screenshot,leaks,tags,note,tech,tls_issuer,tls_not_after,exposure,body_hash,origin_ip,origin_confidence,origin_evidence`

func scanAsset(row interface{ Scan(...any) error }) (*model.Asset, error) {
	var a model.Asset
	var cdn int
	var first, last sql.NullString
	var removed sql.NullString
	var tlsNA sql.NullString
	if err := row.Scan(&a.ID, &a.ProjectID, &a.Root, &a.Host, &a.IP, &a.Port, &a.Service,
		&a.Scheme, &a.Title, &a.Server, &a.StatusCode, &cdn, &a.Source, &a.Extra,
		&first, &last, &removed, &a.LastChangeType,
		&a.Fingerprint, &a.Screenshot, &a.Leaks, &a.Tags, &a.Note,
		&a.Tech, &a.TLSIssuer, &tlsNA, &a.Exposure, &a.BodyHash,
		&a.OriginIP, &a.OriginConfidence, &a.OriginEvidence); err != nil {
		return nil, err
	}
	a.CDN = cdn != 0
	a.FirstSeenAt = mustTime(first)
	a.LastSeenAt = mustTime(last)
	if tlsNA.Valid && tlsNA.String != "" {
		if t, e := time.Parse(time.RFC3339, tlsNA.String); e == nil {
			a.TLSNotAfter = &t
		}
	}
	if removed.Valid && removed.String != "" {
		if t, e := time.Parse(time.RFC3339, removed.String); e == nil {
			a.RemovedAt = &t
		}
	}
	return &a, nil
}

// UpsertAsset 插入或刷新资产。存在则刷新 last_seen_at，指纹字段用非空新值覆盖旧值，
// 返回值 inserted=true 表示新增，false 表示刷新已有记录。
func (s *Store) UpsertAsset(a *model.Asset) (inserted bool, err error) {
	now := fmtTime(time.Now())
	if a.FirstSeenAt.IsZero() {
		a.FirstSeenAt = time.Now()
	}
	a.LastSeenAt = time.Now()
	// 先查后插精确判断新增：Windows / modernc 驱动下 upsert 命中与纯插入的
	// RowsAffected 语义不一致（纯 INSERT 偶发返回 0），不能用 RowsAffected 区分。
	var cnt int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE project_id=? AND host=? AND ip=? AND port=? AND service=?`,
		a.ProjectID, a.Host, a.IP, a.Port, a.Service).Scan(&cnt); err != nil {
		return false, err
	}
	existed := cnt > 0
	_, err = s.db.Exec(`INSERT INTO assets(project_id,root,host,ip,port,service,scheme,title,server,status_code,cdn,source,extra,first_seen_at,last_seen_at,fingerprint,screenshot,leaks,tech,tls_issuer,tls_not_after,exposure,body_hash,origin_ip,origin_confidence,origin_evidence)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(project_id,host,ip,port,service) DO UPDATE SET
		  root=CASE WHEN excluded.root<>'' THEN excluded.root ELSE assets.root END,
		  scheme=CASE WHEN excluded.scheme<>'' THEN excluded.scheme ELSE assets.scheme END,
		  title=CASE WHEN excluded.title<>'' THEN excluded.title ELSE assets.title END,
		  server=CASE WHEN excluded.server<>'' THEN excluded.server ELSE assets.server END,
		  status_code=CASE WHEN excluded.status_code<>0 THEN excluded.status_code ELSE assets.status_code END,
		  cdn=CASE WHEN excluded.cdn<>0 THEN excluded.cdn ELSE assets.cdn END,
		  source=CASE WHEN excluded.source='' THEN assets.source ELSE excluded.source END,
		  extra=CASE WHEN excluded.extra<>'' THEN excluded.extra ELSE assets.extra END,
		  fingerprint=CASE WHEN excluded.fingerprint<>'' THEN excluded.fingerprint ELSE assets.fingerprint END,
		  screenshot=CASE WHEN excluded.screenshot<>'' THEN excluded.screenshot ELSE assets.screenshot END,
		  leaks=CASE WHEN excluded.leaks<>'' THEN excluded.leaks ELSE assets.leaks END,
		  tech=CASE WHEN excluded.tech<>'' THEN excluded.tech ELSE assets.tech END,
		  tls_issuer=CASE WHEN excluded.tls_issuer<>'' THEN excluded.tls_issuer ELSE assets.tls_issuer END,
		  tls_not_after=CASE WHEN excluded.tls_not_after<>'' THEN excluded.tls_not_after ELSE assets.tls_not_after END,
		  exposure=CASE WHEN excluded.exposure<>'' THEN excluded.exposure ELSE assets.exposure END,
	  body_hash=CASE WHEN excluded.body_hash<>'' THEN excluded.body_hash ELSE assets.body_hash END,
	  origin_ip=CASE WHEN excluded.origin_ip<>'' THEN excluded.origin_ip ELSE assets.origin_ip END,
	  origin_confidence=CASE WHEN excluded.origin_confidence<>'' THEN excluded.origin_confidence ELSE assets.origin_confidence END,
	  origin_evidence=CASE WHEN excluded.origin_evidence<>'' THEN excluded.origin_evidence ELSE assets.origin_evidence END,
		  removed_at=NULL,
		  last_seen_at=excluded.last_seen_at`,
		a.ProjectID, a.Root, a.Host, a.IP, a.Port, a.Service, a.Scheme, a.Title, a.Server,
		a.StatusCode, boolInt(a.CDN), a.Source, a.Extra, fmtTime(a.FirstSeenAt), now,
		a.Fingerprint, a.Screenshot, a.Leaks, a.Tech, a.TLSIssuer, tlsNotAfterStr(a), a.Exposure, a.BodyHash,
		a.OriginIP, a.OriginConfidence, a.OriginEvidence)
	if err != nil {
		return false, fmt.Errorf("写入资产失败: %w", err)
	}
	return !existed, nil
}

// boolInt 布尔转 int。
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// tlsNotAfterStr 时间指针转 RFC3339 串（nil → 空串）。
func tlsNotAfterStr(a *model.Asset) string {
	if a.TLSNotAfter == nil {
		return ""
	}
	return fmtTime(*a.TLSNotAfter)
}

// GetAsset 按业务键查询资产。
func (s *Store) GetAsset(projectID string, k model.AssetKey) (*model.Asset, error) {
	row := s.db.QueryRow(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND host=? AND ip=? AND port=? AND service=?`,
		projectID, k.Host, k.IP, k.Port, k.Service)
	a, err := scanAsset(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return a, err
}

// ListAssets 按项目列出资产，root/host/tag 可选过滤，支持分页。
func (s *Store) ListAssets(projectID, root, host, tag, tech string, onlyActive bool, limit, offset int) ([]*model.Asset, int, error) {
	where, args := assetWhere(projectID, root, host, tag, tech, onlyActive)
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 200
	}
	q := `SELECT ` + assetCols + ` FROM assets ` + where + ` ORDER BY last_seen_at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*model.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// GetAssetsByHost 拉取项目内指定域名（host）的全部资产明细行，含已下线（域名详情弹窗用）。
// 纯端口型资产 host 为空、聚合时以 IP 归组，因此同时匹配 host=参数 或 (host='' AND ip=参数)。
func (s *Store) GetAssetsByHost(projectID, host string) ([]*model.Asset, error) {
	rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND (host=? OR (host='' AND ip=?))`,
		projectID, host, host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// assetWhere 组装过滤条件。
func assetWhere(projectID, root, host, tag, tech string, onlyActive bool) (string, []any) {
	conds := []string{"project_id=?"}
	args := []any{projectID}
	if root != "" {
		// "__none__" 是前端目标下拉「未归属」的哨兵值（root='' 无法区分「未筛选」）。
		if root == "__none__" {
			conds = append(conds, "root=''")
		} else {
			conds = append(conds, "root=?")
			args = append(args, root)
		}
	}
	if host != "" {
		// v6.7.1：LIKE 通配符转义——搜索框输入 % / _ 会被当通配符（搜 "100%"
		// 意外命中任意中间字符；下划线同理）。
		escaped := likeEscape(host)
		conds = append(conds, "(host LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')")
		args = append(args, "%"+escaped+"%", "%"+escaped+"%")
	}
	if tag != "" {
		// tags 为逗号分隔串：LIKE 匹配任一段（前后加逗号归一化避免子串误命中）。
		conds = append(conds, "(','||tags||',') LIKE ?")
		args = append(args, "%,"+tag+",%")
	}
	if tech != "" {
		// v6.18.0: 组件反查过滤——走 asset_tech 关联表（索引化，比 LIKE JSON 可靠）。
		conds = append(conds, "id IN (SELECT asset_id FROM asset_tech WHERE tech=?)")
		args = append(args, tech)
	}
	if onlyActive {
		conds = append(conds, "removed_at IS NULL")
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

// ListActiveAssets 全量拉取项目当前有效资产（diff 用）。
func (s *Store) ListActiveAssets(projectID string) ([]*model.Asset, error) {
	rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND removed_at IS NULL`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListImportAssets 返回项目内导入产生的资产（source 含 import；含已下线条目——
// 只要用户导入过，该资产就一直参与重扫末段的存活验证）。
func (s *Store) ListImportAssets(projectID string, limit int) ([]*model.Asset, error) {
	if limit <= 0 {
		limit = importsProbeLimit
	}
	rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND source LIKE '%import%' ORDER BY id LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*model.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ExistsHosts 返回 projectID 下已存在的主机名集合（host 精确匹配，导入去重用）。
// 域名条目按 host 去重而非精确键：扫描入库的域名行是「一行一 IP」展开形态，
// 导入条目（IP 为空）与任何一行 host 相同即视为重复。
func (s *Store) ExistsHosts(projectID string, hosts []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(hosts) == 0 {
		return out, nil
	}
	for start := 0; start < len(hosts); start += batchChunkSize {
		end := start + batchChunkSize
		if end > len(hosts) {
			end = len(hosts)
		}
		chunk := hosts[start:end]
		conds := make([]string, 0, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, projectID)
		seen := map[string]bool{}
		for _, h := range chunk {
			if seen[h] {
				continue
			}
			seen[h] = true
			conds = append(conds, "host=?")
			args = append(args, h)
		}
		rows, err := s.db.Query(`SELECT DISTINCT host FROM assets WHERE project_id=? AND (`+strings.Join(conds, " OR ")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				return nil, err
			}
			out[h] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// MarkAssetsRemoved 将本轮未命中的资产标记为移除（同时记下线变动，标红用）。
func (s *Store) MarkAssetsRemoved(projectID string, keys []model.AssetKey) error {
	if len(keys) == 0 {
		return nil
	}
	now := fmtTime(time.Now())
	for _, k := range keys {
		if _, err := s.db.Exec(`UPDATE assets SET removed_at=?, last_change_type='removed' WHERE project_id=? AND host=? AND ip=? AND port=? AND service=? AND removed_at IS NULL`,
			now, projectID, k.Host, k.IP, k.Port, k.Service); err != nil {
			return err
		}
	}
	return nil
}

// MarkAssetsChangeType 批量写入资产最近一次变动类型（标色用）：
// ct = first_seen / back / changed；空串表示清除。只在存在该键时更新。
func (s *Store) MarkAssetsChangeType(projectID string, keys []model.AssetKey, ct string) error {
	if len(keys) == 0 {
		return nil
	}
	for _, k := range keys {
		if _, err := s.db.Exec(`UPDATE assets SET last_change_type=? WHERE project_id=? AND host=? AND ip=? AND port=? AND service=?`,
			ct, projectID, k.Host, k.IP, k.Port, k.Service); err != nil {
			return err
		}
	}
	return nil
}

// ClearAllChangeTypes 清空项目全部资产的变动标记（新一轮 diff 开始前调用，保证标色只反映最近一轮）。
func (s *Store) ClearAllChangeTypes(projectID string) error {
	if _, err := s.db.Exec(`UPDATE assets SET last_change_type='' WHERE project_id=?`, projectID); err != nil {
		return err
	}
	return nil
}

// CountActiveAssets 统计项目有效资产数。
func (s *Store) CountActiveAssets(projectID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE project_id=? AND removed_at IS NULL`, projectID).Scan(&n)
	return n, err
}

// DeleteAssetsByProject 清空项目资产（重建扫描用）。
func (s *Store) DeleteAssetsByProject(projectID string) error {
	_, err := s.db.Exec(`DELETE FROM assets WHERE project_id=?`, projectID)
	return err
}

// HostAsset 按域名聚合视图：一行 = 一个域名（或纯 IP 资产的 IP），收集其全部 IP / 端口 / 服务等。
// JSON 序列化供前端资产列表使用（agg=1 模式）。
type HostAsset struct {
	model.Asset
	IPs        []string `json:"ips"`         // 去重后的解析 IP（升序）
	Ports      []int    `json:"ports"`       // 去重后的端口（升序）
	Services   []string `json:"services"`    // 去重后的服务名（首现顺序）
	Titles     []string `json:"titles"`      // 非空标题（去重）
	Servers    []string `json:"servers"`     // 非空 Server（去重）
	Tags       []string `json:"tags"`        // 组内人工标签（去重）
	IconHash   string   `json:"icon_hash,omitempty"` // v6.10.0 组内 favicon hash（同图标聚类）
	Note       string   `json:"note"`        // 组内首个非空备注
	IPCount    int      `json:"ip_count"`    // 去重 IP 数
	PortCount  int      `json:"port_count"`  // 去重端口数
}

// dedupAppend 通用去重追加（保持首现顺序）。
func dedupAppend[T comparable](list []T, v T) []T {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// ListHostAssets 按域名聚合列出项目资产：同一 Host 的所有 (IP, 端口, 服务) 合并为一行。
// root / q 过滤语义与 ListAssets 一致；onlyActive 排除已下线；排序与 ListAssets 相同（最后在线优先）。
// 返回聚合行 + 聚合行总数（口径与列表页一致）。
// v6.16.0：limit/offset 现在作用于**聚合后的分组**——原先作用于原始资产行，
// 同一 Host 的行跨 500 条边界时会出现在两页里（每页行数不足且互相重复）。
// 实现上先在无 offset 的大窗口（≤20000 行）内完成聚合，再对分组切片做窗口。
// 注意：匹配行超过 20000 时窗口外的组不参与聚合，total 为近似值（v6.16.1 注明）。
func (s *Store) ListHostAssets(projectID, root, q, tag, tech string, onlyActive bool, limit, offset int) ([]*HostAsset, int, error) {
	// 聚合窗口：不分页地取全部匹配行（上限 20000 行防失控）。
	window := 20000
	assets, _, err := s.ListAssets(projectID, root, q, tag, tech, onlyActive, window, 0)
	if err != nil {
		return nil, 0, err
	}
	// order 保持聚合行首现顺序（即 ListAssets 的排序）。
	order := []string{}
	groups := map[string]*HostAsset{}
	for _, a := range assets {
		key := a.Host
		if key == "" {
			key = a.IP // 纯端口型资产以 IP 作为聚合标识
		}
		if key == "" {
			key = "-" // 兜底：无 Host 无 IP
		}
		g, ok := groups[key]
		if !ok {
			g = &HostAsset{Asset: *a}
			g.IPs, g.Ports, g.Services, g.Titles, g.Servers = []string{}, []int{}, []string{}, []string{}, []string{}
			groups[key] = g
			order = append(order, key)
		} else {
			// 聚合行主记录取「信息最丰富」的一条：优先保留有标题/状态码的行。
			// v6.16.0 rev2：替换主记录时不得让组内最早 FirstSeenAt 回退——
			// 下方的逐成员 min-check 无法恢复"已处理成员"的更早值（替换发生在
			// 成员之间）。早先一版在此处对 newer-first_seen 成员直接替换+continue，
			// 导致其 IP/端口/标题聚合被整段跳过（回归，已撤销该写法）。
			if (g.Title == "" && a.Title != "") || (g.StatusCode == 0 && a.StatusCode != 0) ||
				(g.Scheme == "" && a.Scheme != "") {
				saved := *g      // 复制聚合组（保留已收集的 IP/端口/服务列表）
				saved.Asset = *a // 用信息更丰富的一条作为主展示记录
				if g.FirstSeenAt.Before(a.FirstSeenAt) {
					saved.FirstSeenAt = g.FirstSeenAt // 保留组内已累积的最早 first_seen
				}
				// v6.16.0: sibling-field preservation - replacement must not regress
				// aggregated extremes/flags (same class as the FirstSeenAt fix).
				if g.LastSeenAt.After(a.LastSeenAt) {
					saved.LastSeenAt = g.LastSeenAt // keep the group's latest last_seen
				}
				if g.CDN {
					saved.CDN = true // any CDN member marks the whole group
				}
				if a.LastChangeType == "" && g.LastChangeType != "" {
					saved.LastChangeType = g.LastChangeType // don't wipe a recorded change flag
				}
				*g = saved
			}
		}
		if a.IP != "" {
			g.IPs = dedupAppend(g.IPs, a.IP)
		}
		if a.Port > 0 {
			g.Ports = dedupAppend(g.Ports, a.Port)
		}
		if a.Service != "" {
			g.Services = dedupAppend(g.Services, a.Service)
		}
		if a.Title != "" {
			g.Titles = dedupAppend(g.Titles, a.Title)
		}
		if a.Server != "" {
			g.Servers = dedupAppend(g.Servers, a.Server)
		}
		// v6.17.2: 敏感信息/暴露面命中并入聚合行（此前只带主记录值，组内其他成员
		// 的命中在聚合视图不可见）——首个非空语义与 Title/Server 一致。
		if g.Leaks == "" {
			g.Leaks = a.Leaks
		}
		if g.Exposure == "" {
			g.Exposure = a.Exposure
		}
		// 指纹 / 截图取组内首个非空；标签归组去重；备注取首个非空。
		if g.Fingerprint == "" {
			g.Fingerprint = a.Fingerprint
		}
		if g.Screenshot == "" {
			g.Screenshot = a.Screenshot
		}
		if a.Tags != "" {
			for _, t := range strings.Split(a.Tags, ",") {
				if t = strings.TrimSpace(t); t != "" {
					g.Tags = dedupAppend(g.Tags, t)
				}
			}
		}
		if g.Note == "" {
			g.Note = a.Note
		}
		// 行级变动状态聚合：任一组成资产变动即整行标记（红 > 绿优先级）。
		switch a.LastChangeType {
		case "changed", "removed":
			g.LastChangeType = a.LastChangeType
		case "first_seen", "back":
			if g.LastChangeType != "changed" && g.LastChangeType != "removed" {
				g.LastChangeType = a.LastChangeType
			}
		}
		if a.CDN {
			g.CDN = true
		}
		if a.RemovedAt != nil && g.RemovedAt == nil {
			t := *a.RemovedAt
			g.RemovedAt = &t
		}
		// v6.7.1：首现时间取组内最早的非零值（主记录可能是无 first_seen 的纯端口行，
		// 零值哨兵显示 "-" 的外观问题）。
		if !a.FirstSeenAt.IsZero() && (g.FirstSeenAt.IsZero() || a.FirstSeenAt.Before(g.FirstSeenAt)) {
			g.FirstSeenAt = a.FirstSeenAt
		}
		if a.LastSeenAt.After(g.LastSeenAt) {
			g.LastSeenAt = a.LastSeenAt
		}
		if g.LastSeenAt.IsZero() {
			g.LastSeenAt = a.LastSeenAt
		}
		g.Source = a.Source // 组内取最后一条（排序后首条）即可
	}
	out := make([]*HostAsset, 0, len(order))
	for _, key := range order {
		g := groups[key]
		g.IPCount = len(g.IPs)
		g.PortCount = len(g.Ports)
		sort.Ints(g.Ports)
		out = append(out, g)
	}
	// v6.16.0：窗口作用于聚合分组（原实现对原始行分页导致跨页重复）。
	if offset < 0 {
		offset = 0
	}
	if offset >= len(out) {
		return []*HostAsset{}, len(out), nil
	}
	end := len(out)
	if limit > 0 && offset+limit < end {
		end = offset + limit
	}
	return out[offset:end], len(out), nil
}

// ImportDomains 批量导入用户手工收集的域名 / IP 资产（如从其他工具、测绘平台导出的结果）。
// 不做任何网络请求：host 无法解析时置 host=""（纯 IP 资产，前端域名聚合视图以 IP 归组展示）。
// 幂等：已存在的资产仅刷新归属根域与最后在线时间，不覆盖扫描指纹。
func (s *Store) ImportDomains(projectID string, entries []model.Asset) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	// v6.6.1：改为批量事务 upsert（原实现逐条 SELECT+INSERT 共 2N 次往返且无事务，
	// 最多 5000 条导入在 HTTP 同步路径上明显偏慢）。语义与逐条 UpsertAsset 一致。
	ptrs := make([]*model.Asset, 0, len(entries))
	for i := range entries {
		a := entries[i]
		a.ProjectID = projectID
		a.Source = "import"
		ptrs = append(ptrs, &a)
	}
	return s.UpsertAssetsBatch(ptrs)
}

// batchChunkSize 批量查询/写入的分片大小：SQLite 默认 999 绑定参数上限，
// 每键 4 参数，200 键 = 800 参数，留出安全余量。
const batchChunkSize = 200

// GetAssetsByKeys 按业务键批量查询资产（分批 OR 键组替代逐条 SELECT，大项目入库提速）。
// 返回 map 键序：host|port|ip|service（diff.go 的 assetStoreKey 与 web 层去重键同序，
// v6.6.1 修正注释——原注释写的是 host|ip|port|service，与实现不符）。
func (s *Store) GetAssetsByKeys(projectID string, keys []model.AssetKey) (map[string]*model.Asset, error) {
	out := map[string]*model.Asset{}
	for start := 0; start < len(keys); start += batchChunkSize {
		end := start + batchChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		conds := make([]string, 0, end-start)
		args := make([]any, 0, (end-start)*4+1)
		args = append(args, projectID)
		for _, k := range keys[start:end] {
			conds = append(conds, "(host=? AND ip=? AND port=? AND service=?)")
			args = append(args, k.Host, k.IP, k.Port, k.Service)
		}
		rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND (`+strings.Join(conds, " OR ")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			a, err := scanAsset(rows)
			if err != nil {
				rows.Close()
				return nil, err
			}
			out[a.Host+"|"+itoaBatch(a.Port)+"|"+a.IP+"|"+a.Service] = a
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}
	return out, nil
}

// itoaBatch int 转字符串（批量键拼装用，避免 strconv 别名冲突）。
func itoaBatch(n int) string { return strconv.Itoa(n) }

// upsertAssetStmt 批量 upsert 单条 SQL（与 UpsertAsset 相同语义：指纹字段非空新值覆盖旧值；
// tags / note 为人工维护字段，upsert 永不触碰）。
const upsertAssetStmt = `INSERT INTO assets(project_id,root,host,ip,port,service,scheme,title,server,status_code,cdn,source,extra,first_seen_at,last_seen_at,fingerprint,screenshot,leaks,tech,tls_issuer,tls_not_after,exposure,body_hash,origin_ip,origin_confidence,origin_evidence)
	VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
	ON CONFLICT(project_id,host,ip,port,service) DO UPDATE SET
	  root=CASE WHEN excluded.root<>'' THEN excluded.root ELSE assets.root END,
	  scheme=CASE WHEN excluded.scheme<>'' THEN excluded.scheme ELSE assets.scheme END,
	  title=CASE WHEN excluded.title<>'' THEN excluded.title ELSE assets.title END,
	  server=CASE WHEN excluded.server<>'' THEN excluded.server ELSE assets.server END,
	  status_code=CASE WHEN excluded.status_code<>0 THEN excluded.status_code ELSE assets.status_code END,
	  cdn=CASE WHEN excluded.cdn<>0 THEN excluded.cdn ELSE assets.cdn END,
	  source=CASE WHEN excluded.source='' THEN assets.source ELSE excluded.source END,
	  extra=CASE WHEN excluded.extra<>'' THEN excluded.extra ELSE assets.extra END,
	  fingerprint=CASE WHEN excluded.fingerprint<>'' THEN excluded.fingerprint ELSE assets.fingerprint END,
	  screenshot=CASE WHEN excluded.screenshot<>'' THEN excluded.screenshot ELSE assets.screenshot END,
	  leaks=CASE WHEN excluded.leaks<>'' THEN excluded.leaks ELSE assets.leaks END,
	  tech=CASE WHEN excluded.tech<>'' THEN excluded.tech ELSE assets.tech END,
	  tls_issuer=CASE WHEN excluded.tls_issuer<>'' THEN excluded.tls_issuer ELSE assets.tls_issuer END,
	  tls_not_after=CASE WHEN excluded.tls_not_after<>'' THEN excluded.tls_not_after ELSE assets.tls_not_after END,
	  exposure=CASE WHEN excluded.exposure<>'' THEN excluded.exposure ELSE assets.exposure END,
	  body_hash=CASE WHEN excluded.body_hash<>'' THEN excluded.body_hash ELSE assets.body_hash END,
	  origin_ip=CASE WHEN excluded.origin_ip<>'' THEN excluded.origin_ip ELSE assets.origin_ip END,
	  origin_confidence=CASE WHEN excluded.origin_confidence<>'' THEN excluded.origin_confidence ELSE assets.origin_confidence END,
	  origin_evidence=CASE WHEN excluded.origin_evidence<>'' THEN excluded.origin_evidence ELSE assets.origin_evidence END,
	  removed_at=NULL,
	  last_seen_at=excluded.last_seen_at`

// UpsertAssetsBatch 批量 upsert 资产（v6.7.0：分片事务——每 200 条一个事务提交，
// 缩短单次写锁持有时间，降低与并发扫描长事务互斥导致 SQLITE_BUSY 的概率；
// 返回新增条数。分片间失败即中止，已提交分片不回滚（幂等 upsert 可重跑）。
func (s *Store) UpsertAssetsBatch(assets []*model.Asset) (int, error) {
	if len(assets) == 0 {
		return 0, nil
	}
	inserted := 0
	now := fmtTime(time.Now())
	for start := 0; start < len(assets); start += batchChunkSize {
		end := start + batchChunkSize
		if end > len(assets) {
			end = len(assets)
		}
		chunk := assets[start:end]
		chunkKeys := make([]model.AssetKey, 0, len(chunk))
		for _, a := range chunk {
			chunkKeys = append(chunkKeys, a.Key())
		}
		pre, err := s.GetAssetsByKeys(assets[0].ProjectID, chunkKeys)
		if err != nil {
			return inserted, err
		}
		tx, err := s.db.Begin()
		if err != nil {
			return inserted, err
		}
		if err := func() error {
			stmt, err := tx.Prepare(upsertAssetStmt)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, a := range chunk {
				if a.FirstSeenAt.IsZero() {
					a.FirstSeenAt = time.Now()
				}
				a.LastSeenAt = time.Now()
				if _, ok := pre[a.Host+"|"+itoaBatch(a.Port)+"|"+a.IP+"|"+a.Service]; !ok {
					inserted++
				}
				if _, err := stmt.Exec(a.ProjectID, a.Root, a.Host, a.IP, a.Port, a.Service,
					a.Scheme, a.Title, a.Server, a.StatusCode, boolInt(a.CDN), a.Source, a.Extra,
					fmtTime(a.FirstSeenAt), now, a.Fingerprint, a.Screenshot, a.Leaks,
					a.Tech, a.TLSIssuer, tlsNotAfterStr(a), a.Exposure, a.BodyHash,
					a.OriginIP, a.OriginConfidence, a.OriginEvidence); err != nil {
					return fmt.Errorf("批量写入资产失败 (%s): %w", a.Host, err)
				}
			}
			if err := tx.Commit(); err != nil {
				_ = tx.Rollback()
				return err
			}
			// v6.18.0: 组件反查同步——本 chunk 提交后按键重建 asset_tech 行。
			if err := s.syncAssetTechByKeys(assets[0].ProjectID, chunkKeys); err != nil {
				return err
			}
			return nil
		}(); err != nil {
			_ = tx.Rollback()
			return inserted, err
		}
	}
	return inserted, nil
}

// markKeysSQL 批量变动标记的 WHERE 片段："(host=? AND ip=? AND port=? AND service=?) OR ..."。
func markKeysSQL(chunk []model.AssetKey) (string, []any) {
	conds := make([]string, 0, len(chunk))
	args := make([]any, 0, len(chunk)*4)
	for _, k := range chunk {
		conds = append(conds, "(host=? AND ip=? AND port=? AND service=?)")
		args = append(args, k.Host, k.IP, k.Port, k.Service)
	}
	return strings.Join(conds, " OR "), args
}

// MarkAssetsChangeTypeBatch 批量写入变动类型（v6.7.0：分片事务提交，每片 200 键）。
// ct = first_seen / back / changed。
func (s *Store) MarkAssetsChangeTypeBatch(projectID string, keys []model.AssetKey, ct string) error {
	for start := 0; start < len(keys); start += batchChunkSize {
		end := start + batchChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		where, args := markKeysSQL(keys[start:end])
		if _, err := tx.Exec(`UPDATE assets SET last_change_type=? WHERE project_id=? AND (`+where+`)`,
			append([]any{ct, projectID}, args...)...); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// MarkAssetsRemovedBatch 批量标记资产下线（v6.7.0：分片事务提交，每片 200 键）。
func (s *Store) MarkAssetsRemovedBatch(projectID string, keys []model.AssetKey) error {
	now := fmtTime(time.Now())
	for start := 0; start < len(keys); start += batchChunkSize {
		end := start + batchChunkSize
		if end > len(keys) {
			end = len(keys)
		}
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		where, args := markKeysSQL(keys[start:end])
		if _, err := tx.Exec(`UPDATE assets SET removed_at=?, last_change_type='removed' WHERE project_id=? AND removed_at IS NULL AND (`+where+`)`,
			append([]any{now, projectID}, args...)...); err != nil {
			_ = tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// UpdateAssetTagsNote 更新资产的人工标签与备注（tags 逗号分隔；扫描 upsert 不覆盖这两列）。
// v6.6.1：加 project_id 条件——原实现按全局资产 id 更新，可用任意合法项目 id
// 跨项目修改其他项目的资产，破坏项目隔离语义。
func (s *Store) UpdateAssetTagsNote(projectID string, id int64, tags, note string) error {
	res, err := s.db.Exec(`UPDATE assets SET tags=?, note=? WHERE id=? AND project_id=?`, tags, note, id, projectID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ProjectRoots 项目的归属目标清单（前端目标筛选下拉用）。
type ProjectRoots struct {
	Roots      []string `json:"roots"`      // 非空 root，升序
	Unassigned bool     `json:"unassigned"` // 是否存在 root='' 的资产（前端渲染「未归属」项）
}

// ListProjectRoots 拉取项目内出现过的全部归属目标（DISTINCT root，升序），
// 并标记是否存在未归属（root=''）资产。供目标筛选下拉使用——原先前端只从当前
// 页 500 条里取值，资产多时后面的目标永远不会出现在下拉里。
func (s *Store) ListProjectRoots(projectID string) (*ProjectRoots, error) {
	rows, err := s.db.Query(`SELECT DISTINCT root FROM assets WHERE project_id=? ORDER BY root`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &ProjectRoots{Roots: []string{}}
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, err
		}
		if r == "" {
			out.Unassigned = true
			continue
		}
		out.Roots = append(out.Roots, r)
	}
	return out, rows.Err()
}

// ListProjectHostLabels 项目历史子域的首段标签去重列表（v6.9.0 子域变异用）。
// 取 host 首段（如 oa.dev.example.com → oa），上限 500 行 / 去重后 50 个。
func (s *Store) ListProjectHostLabels(projectID string) []string {
	rows, err := s.db.Query(`SELECT DISTINCT host FROM assets WHERE project_id=? AND host<>'' LIMIT 500`, projectID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var h string
		if rows.Scan(&h) != nil {
			continue
		}
		parts := strings.SplitN(h, ".", 2)
		label := strings.ToLower(strings.TrimSpace(parts[0]))
		if label == "" || len(label) > 30 || seen[label] || strings.Contains(label, "_") {
			continue
		}
		seen[label] = true
		out = append(out, label)
		if len(out) >= 50 {
			break
		}
	}
	return out
}

// ListAssetTags 项目内全部已使用的标签（去重排序）。
func (s *Store) ListAssetTags(projectID string) ([]string, error) {
	rows, err := s.db.Query(`SELECT tags FROM assets WHERE project_id=? AND tags<>''`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	seen := map[string]bool{}
	var out []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		for _, t := range strings.Split(raw, ",") {
			t = strings.TrimSpace(t)
			if t != "" && !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out, rows.Err()
}
// ListAssetsByIcon 按favicon hash 过滤项目资产（v6.10.0 同图标聚类）。
// extra 以 JSON 存储，用 LIKE 匹配 favicon 键值；返回明细行（域名聚合前端处理）。
func (s *Store) ListAssetsByIcon(projectID, iconHash string, limit, offset int) ([]*model.Asset, int, error) {
	if iconHash == "" {
		return nil, 0, ErrNotFound
	}
	pattern := `%"favicon":"` + likeEscape(iconHash) + `"%`
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE project_id=? AND extra LIKE ?`,
		projectID, pattern).Scan(&total); err != nil {
		return nil, 0, err
	}
	if limit <= 0 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}
	// v6.16.0: honor offset so the frontend pager works in icon-filter mode too.
	rows, err := s.db.Query(`SELECT `+assetCols+` FROM assets WHERE project_id=? AND extra LIKE ? ORDER BY host, port LIMIT ? OFFSET ?`,
		projectID, pattern, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []*model.Asset
	for rows.Next() {
		a, err := scanAsset(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

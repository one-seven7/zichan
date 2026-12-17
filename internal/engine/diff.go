package engine

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
	"zichan/internal/notify"
)

// diffResult 入库与对比结果。
type diffResult struct {
	Total   int
	Added   int
	Removed int
	Changed int
}

// maxEventsPerRun 单次扫描事件落库上限，防止刷屏。
const maxEventsPerRun = 500

// persistAndDiff 资产入库并与上一轮快照对比，产生变动事件（批量事务版）。
// 流程：批量拉旧值 → 内存比对 → 批量 upsert（事务）→ 批量标记变动类型（事务）
// → 批量标记下线（事务）→ 批量写事件（事务）。逐条 SQL 全部替换为分批事务，
// 大项目入库从 O(N) 次自动提交降为 O(N/200) 次事务提交。
func (p *Pipeline) persistAndDiff(proj *model.Project, runID int64, all []*model.Asset) (*diffResult, error) {
	res := &diffResult{Total: len(all)}
	// 新一轮对比开始前清空上轮变动标记，保证标色只反映最近一轮。
	if err := p.Store.ClearAllChangeTypes(proj.ID); err != nil {
		return nil, err
	}
	prev, err := p.Store.ListActiveAssets(proj.ID)
	if err != nil {
		return nil, err
	}
	// 批量拉取本轮资产对应的旧记录。
	keys := make([]model.AssetKey, 0, len(all))
	for _, a := range all {
		keys = append(keys, a.Key())
	}
	oldBySvc, err := p.Store.GetAssetsByKeys(proj.ID, keys)
	if err != nil {
		return nil, err
	}
	// 旧值键还兼容无 service 段的历史行：同键无 service 命中时视作同资产。
	oldByNoSvc := map[string]*model.Asset{}
	for k, v := range oldBySvc {
		parts := strings.SplitN(k, "|", 4)
		if len(parts) == 4 {
			nosvc := parts[0] + "|" + parts[1] + "|" + parts[2] + "|"
			if _, ok := oldByNoSvc[nosvc]; !ok {
				oldByNoSvc[nosvc] = v
			}
		}
	}
	// 内存比对分类。
	var toUpsert []*model.Asset
	firstSeenKeys := []model.AssetKey{}
	backKeys := []model.AssetKey{}
	changedKeys := []model.AssetKey{}
	seen := map[string]bool{}          // 本轮出现过的 base 键（host|port|ip|，无 service 段）
	svcOnBase := map[string]bool{}     // 本轮出现过的 精确服务形态（base+"|"+service），removed 服务退役判定用
	var events []*model.AssetEvent
	putEvent := func(t string, a *model.Asset, detail string) {
		events = append(events, &model.AssetEvent{
			ProjectID: proj.ID, RunID: runID, Type: t, AssetKey: a.Host + "|" + a.IP + "|" + strconv.Itoa(a.Port),
			Host: a.Host, IP: a.IP, Port: a.Port, Detail: detail,
		})
		// 实时推送资产变动事件到 WebSocket。
		notify.Publish(notify.KindEvent, proj.Name, eventLabel(t)+" "+detail)
	}
	for _, a := range all {
		// v6.6.1 修复：键序必须与 store.GetAssetsByKeys 的 map 键一致（host|port|ip|service）。
		// 此前用 host|ip|port|service 查询，除 ip 恰等于端口串外永远 miss——每轮扫描
		// 全部存量资产误判 first_seen，back/changed/sensitive 三类事件永不触发。
		svcKey := assetStoreKey(a.Host, a.IP, a.Port, a.Service)
		nosvcKey := assetStoreKey(a.Host, a.IP, a.Port, "")
		seen[nosvcKey] = true
		svcOnBase[nosvcKey+"|"+a.Service] = true
		old := oldBySvc[svcKey]
		if old == nil {
			old = oldByNoSvc[nosvcKey]
		}
		if old == nil {
			toUpsert = append(toUpsert, a)
			firstSeenKeys = append(firstSeenKeys, a.Key())
			res.Added++
			putEvent("first_seen", a, "发现资产 "+displayKey(a))
			continue
		}
		reactivated := old.RemovedAt != nil
		changed := fingerprintChanged(old, a)
		toUpsert = append(toUpsert, a)
		switch {
		case reactivated:
			res.Added++
			backKeys = append(backKeys, a.Key())
			putEvent("back", a, "资产重新上线 "+displayKey(a))
		case changed:
			res.Changed++
			changedKeys = append(changedKeys, a.Key())
			putEvent("changed", a, "资产变更 "+displayKey(a)+": "+diffDetail(old, a))
		}
		// 敏感信息泄露：新发现泄露（旧记录无而本轮有）时单独记一条事件，便于事件页检索。
		if a.Leaks != "" && old.Leaks == "" && !reactivated {
			putEvent("sensitive", a, "敏感信息泄露 "+displayKey(a)+": "+leakSummary(a.Leaks))
		}
	}
	// 批量入库（单事务）。
	if _, err := p.Store.UpsertAssetsBatch(toUpsert); err != nil {
		return nil, err
	}
	// 批量写变动标记（各类型单事务）。
	if err := p.Store.MarkAssetsChangeTypeBatch(proj.ID, firstSeenKeys, "first_seen"); err != nil {
		return nil, err
	}
	if err := p.Store.MarkAssetsChangeTypeBatch(proj.ID, backKeys, "back"); err != nil {
		return nil, err
	}
	if err := p.Store.MarkAssetsChangeTypeBatch(proj.ID, changedKeys, "changed"); err != nil {
		return nil, err
	}
	// 上一轮有、本轮无 → 批量标记下线（v6.6.1 重写：服务退役判定）。
	var removedKeys []model.AssetKey
	// removed 事件分界（截断配额用）：removed 事件固定产生在其余类型之后。
	removedEvStart := len(events)
	emptyRound := len(all) == 0 && len(prev) > 0
	for _, pa := range prev {
		base := assetStoreKey(pa.Host, pa.IP, pa.Port, "")
		if seen[base] {
			// 本轮同 base 在场：精确 service 命中的自然保留；旧格式无 service 行
			// (service='') 由 nosvc 兜底匹配覆盖；其余（该 base 本轮换了服务名）
			// 按退役处理——修复同端口旧服务行永久残留、计入在线统计。
			if pa.Service != "" && !svcOnBase[base+"|"+pa.Service] {
				removedKeys = append(removedKeys, model.AssetKey{Host: pa.Host, IP: pa.IP, Port: pa.Port, Service: pa.Service})
				res.Removed++
				putEvent("removed", pa, "资产下线 "+displayKey(pa))
			}
			continue
		}
		removedKeys = append(removedKeys, model.AssetKey{Host: pa.Host, IP: pa.IP, Port: pa.Port, Service: pa.Service})
		res.Removed++
		putEvent("removed", pa, "资产下线 "+displayKey(pa))
	}
	// 空轮次保护：源全挂/断网时本轮 all 为空，不代表资产真的全部下线，跳过
	// removed 对比避免一次网络抖动把全项目标红下线；run 摘要注明（见 FinishRun）。
	if !emptyRound {
		if err := p.Store.MarkAssetsRemovedBatch(proj.ID, removedKeys); err != nil {
			return nil, err
		}
	}
	// 事件落库上限保护（防止刷屏），批量事务写入。
	// v6.6.1：removed 事件固定排在最后，直接 [:max] 截尾会系统性丢弃全部下线事件，
	// 改为按比例保留：removed 至多 1/3 配额，其余类型占满剩余配额，余量让渡。
	if len(events) > maxEventsPerRun {
		other, rem := events[:removedEvStart], events[removedEvStart:]
		remQuota := len(rem)
		if remQuota > maxEventsPerRun/3 {
			remQuota = maxEventsPerRun / 3
		}
		otherQuota := maxEventsPerRun - remQuota
		if len(other) < otherQuota {
			remQuota += otherQuota - len(other)
			otherQuota = len(other)
		}
		trimmed := make([]*model.AssetEvent, 0, otherQuota+remQuota)
		trimmed = append(trimmed, other[:otherQuota]...)
		trimmed = append(trimmed, rem[:remQuota]...)
		events = trimmed
	}
	if err := p.Store.InsertEventsBatch(events); err != nil {
		return nil, err
	}
	msg := fmt.Sprintf("total=%d added=%d removed=%d changed=%d", res.Total, res.Added, res.Removed, res.Changed)
	if emptyRound {
		msg += "（本轮采集为空，疑似源/网络异常，已跳过下线对比）"
	}
	if err := p.Store.FinishRun(runID, "done", msg, res.Total, res.Added, res.Removed, res.Changed); err != nil {
		return nil, err
	}
	return res, nil
}

// leakSummary 从泄露 JSON 提取简短摘要（首条规则名，最多 80 字符）。
func leakSummary(leaksJSON string) string {
	type leakItem struct {
		Rule   string `json:"rule"`
		Match  string `json:"match"`
		Excerpt string `json:"excerpt"`
	}
	var items []leakItem
	if json.Unmarshal([]byte(leaksJSON), &items) != nil || len(items) == 0 {
		return ""
	}
	names := make([]string, 0, len(items))
	for _, it := range items {
		names = append(names, it.Rule)
	}
	s := "命中规则: " + strings.Join(names, ", ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
}

// diffDetail 生成变更描述。
func diffDetail(old, neu *model.Asset) string {
	parts := []string{}
	if old.Title != neu.Title {
		parts = append(parts, "标题 "+orDash(old.Title)+"→"+orDash(neu.Title))
	}
	if old.Server != neu.Server {
		parts = append(parts, "Server "+orDash(old.Server)+"→"+orDash(neu.Server))
	}
	if old.StatusCode != neu.StatusCode {
		parts = append(parts, "状态码 "+strconv.Itoa(old.StatusCode)+"→"+strconv.Itoa(neu.StatusCode))
	}
	if old.IP == "" && neu.IP != "" {
		parts = append(parts, "解析到 IP "+neu.IP)
	}
	if !old.CDN && neu.CDN {
		parts = append(parts, "疑似进入 CDN")
	}
	return strings.Join(parts, ", ")
}

// orDash 空串显示为 "-"。
func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// displayKey 人类可读的资产键。
func displayKey(a *model.Asset) string {
	host := a.Host
	if host == "" {
		host = a.IP
	}
	if a.Port > 0 {
		return host + ":" + strconv.Itoa(a.Port)
	}
	return host
}

// assetStoreKey diff 内存比对用的资产键，键序与 store.GetAssetsByKeys /
// UpsertAssetsBatch 的 map 键一致：host|port|ip|service。
// 注意与事件 asset_key（host|ip|port，del.go/run.go 级联删除口径）是两套格式，不可混用。
func assetStoreKey(host, ip string, port int, service string) string {
	return host + "|" + strconv.Itoa(port) + "|" + ip + "|" + service
}

// itoa strconv.Itoa 简写。
func itoa(n int) string { return strconv.Itoa(n) }

// logLine 引擎日志输出，同时广播到 WebSocket 实时进度。
func logLine(project, msg string) {
	fmt.Printf("[%s] [%s] %s\n", time.Now().Format("15:04:05"), project, msg)
	notify.Publish(notify.KindLog, project, msg)
}

// eventLabel 事件类型中文名。
func eventLabel(t string) string {
	switch t {
	case "first_seen":
		return "🆕 新增"
	case "removed":
		return "🔴 下线"
	case "changed":
		return "🔄 变更"
	case "back":
		return "✅ 上线"
	case "sensitive":
		return "⚠️ 敏感信息"
	}
	return t
}

// LogRequest 供 HTTP 层打印 API 访问日志。
func LogRequest(method, path string, status int) {
	fmt.Printf("[%s] %s %s -> %d\n", time.Now().Format("15:04:05"), method, path, status)
}

// fingerprintChanged 判断指纹字段是否发生变化。
func fingerprintChanged(old, neu *model.Asset) bool {
	return old.Title != neu.Title || old.Server != neu.Server ||
		old.StatusCode != neu.StatusCode || old.Scheme != neu.Scheme ||
		old.Root != neu.Root || old.CDN != neu.CDN ||
		(old.IP == "" && neu.IP != "")
}

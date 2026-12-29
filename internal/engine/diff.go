package engine

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
	"zichan/internal/notify"
	"zichan/internal/store"
)

// diffResult 入库与对比结果。
type diffResult struct {
	Total   int
	Added   int
	Removed int
	Changed int
	Events  int // v6.7.1：本轮实际落库事件数（含 sensitive/exposure，仪表盘/工作台统计口径）
}

// maxEventsPerRun 单次扫描事件落库上限，防止刷屏。
const maxEventsPerRun = 500

// persistAndDiff 资产入库并与上一轮快照对比，产生变动事件（批量事务版）。
// 流程：批量拉旧值 → 内存比对 → 批量 upsert（事务）→ 批量标记变动类型（事务）
// → 批量标记下线（事务）→ 批量写事件（事务）。逐条 SQL 全部替换为分批事务，
// 大项目入库从 O(N) 次自动提交降为 O(N/200) 次事务提交。
func (p *Pipeline) persistAndDiff(proj *model.Project, runID int64, all []*model.Asset, portMode string) (*diffResult, error) {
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
			ProjectID: proj.ID, RunID: runID, Type: t, AssetKey: store.EventAssetKey(a.Host, a.IP, a.Port),
			Host: a.Host, IP: a.IP, Port: a.Port, Detail: detail,
		})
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
		// v6.18.0 源站检测：新检出（旧无新有）记 changed 事件（复用既有类型防膨胀）。
		if a.OriginIP != "" && old.OriginIP == "" {
			putEvent("changed", a, "疑似源站 "+displayKey(a)+": "+a.OriginIP+"（"+a.OriginConfidence+"）")
		}
		// v6.7.0 暴露面：新命中（旧记录无而本轮有）单独记一条事件。
		if a.Exposure != "" && old.Exposure == "" && !reactivated {
			putEvent("exposure", a, "高危暴露面 "+displayKey(a)+": "+exposureSummary(a.Exposure))
		}
		// v6.10.0 内容篡改监控：结构字段（标题/Server/状态码/CDN）全部未变而响应体
		// hash 变化 → 记 content_changed 事件（不计入 changed 统计；30 天内同资产
		// 去重，动态页面首轮误报后不再刷屏）。
		if !changed && !reactivated && old.BodyHash != "" && a.BodyHash != "" && old.BodyHash != a.BodyHash {
			akey := store.EventAssetKey(a.Host, a.IP, a.Port)
			if !p.Store.HasRecentEvent(proj.ID, "content_changed", akey, 30) {
				putEvent("content_changed", a, "页面内容变化 "+displayKey(a)+"（结构指纹未变，响应体 hash 已变更，如非预期请核查页面）")
			}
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
		// v6.16.0 fix: empty-round guard now covers events too - previously only
		// MarkAssetsRemovedBatch was gated, so a single network blip still flooded
		// fake "removed" events (emitted, stored, pushed) and repeated next round.
		if emptyRound {
			continue
		}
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
	// v6.13.3：WS/Webhook 实时推送移到事件落库之后——原实现 putEvent 生成即推送，
	// 超过 maxEventsPerRun 被截断丢弃的事件也会推送到实时通道，通知口径与事件页 /
	// 仪表盘统计不一致；现在只推送实际落库的事件。
	// v6.17.0 降噪推送：抖动抑制 + 静默时段 + 同根域摘要合并。
	hostRoots := map[string]string{}
	for _, a := range prev {
		if a.Host != "" {
			hostRoots[a.Host] = a.Root
		}
	}
	for _, a := range all {
		if a.Host != "" && hostRoots[a.Host] == "" {
			hostRoots[a.Host] = a.Root
		}
	}
	p.publishEvents(proj, events, hostRoots)
	msg := fmt.Sprintf("total=%d added=%d removed=%d changed=%d", res.Total, res.Added, res.Removed, res.Changed)
	// v6.18.0: 运行摘要记录实际端口扫描模式（connect/naabu）——使漏扫可解释。
	if portMode != "" {
		msg = "[portmode:" + portMode + "] " + msg
	}
	if emptyRound {
		msg += "（本轮采集为空，疑似源/网络异常，已跳过下线对比）"
	}
	// v6.7.1：Events 记录截断后的实际落库数（sensitive/exposure 一并计入统计口径）。
	// v6.16.0 fix: emit expiry events BEFORE counting so tls_expiry/domain_expiry
	// land in res.Events (previously excluded from dashboard/workbench counts).
	expiryN := p.emitExpiryEvents(proj, all)
	res.Events = len(events) + expiryN
	// v6.9.0 到期告警：TLS 证书 / 域名 WHOIS 临期（<30 天）记事件（30 天内同资产去重）。
	if err := p.Store.FinishRun(runID, "done", msg, res.Total, res.Added, res.Removed, res.Changed); err != nil {
		return nil, err
	}
	return res, nil
}

// emitExpiryEvents 扫描入库后检查 TLS 证书与域名 WHOIS 临期（<30 天），
// 记 tls_expiry / domain_expiry 事件（30 天内同项目同资产键去重，避免每轮刷屏）。
func (p *Pipeline) emitExpiryEvents(proj *model.Project, all []*model.Asset) (emitted int) {
	for _, a := range all {
		host := a.Host
		if host == "" {
			host = a.IP
		}
		// v6.16.0 rev2: the tls_expiry KEY must stay IP-independent ("host|port",
		// the legacy format). HasRecentEvent dedups by exact asset_key match - an
		// EventAssetKey (host|ip|port) would re-alert once per distinct IP inside
		// the 30-day window (CDN/multi-A domains rotate IPs) and fire up to N
		// events per round for multi-A records. Display columns keep host/ip/port.
		key := host + "|" + strconv.Itoa(a.Port)
		// TLS 证书临期
		if a.TLSNotAfter != nil {
			days := int(time.Until(*a.TLSNotAfter).Hours() / 24)
			if days >= 0 && days < 30 && !p.Store.HasRecentEvent(proj.ID, "tls_expiry", key, 30) {
				detail := fmt.Sprintf("TLS 证书将于 %d 天后到期（%s）: %s", days, a.TLSNotAfter.Format("2006-01-02"), displayKey(a))
				_ = p.Store.InsertEvent(&model.AssetEvent{ProjectID: proj.ID, Type: "tls_expiry", AssetKey: key, Host: a.Host, IP: a.IP, Port: a.Port, Detail: detail})
				notify.Publish(notify.KindEvent, proj.Name, "⚠️ "+detail)
				emitted++
			}
		}
		// 域名 WHOIS 到期临期（extra.dns.whois.expiry，仅根域行）
		if a.Port == 0 && a.Host != "" {
			if expStr := whoisExpiryFromExtra(a.Extra); expStr != "" {
				if exp, err := time.Parse("2006-01-02", expStr); err == nil {
					days := int(time.Until(exp).Hours() / 24)
					// v6.16.0: domain_expiry key also converged on EventAssetKey.
					dkey := store.EventAssetKey(a.Host, "", 0)
					if days >= 0 && days < 30 && !p.Store.HasRecentEvent(proj.ID, "domain_expiry", dkey, 30) {
						detail := fmt.Sprintf("域名将于 %d 天后到期（%s）: %s", days, expStr, a.Host)
						_ = p.Store.InsertEvent(&model.AssetEvent{ProjectID: proj.ID, Type: "domain_expiry", AssetKey: dkey, Host: a.Host, IP: "", Port: 0, Detail: detail})
						notify.Publish(notify.KindEvent, proj.Name, "⚠️ "+detail)
						emitted++
					}
				}
			}
		}
	}
	return emitted
}

// whoisExpiryFromExtra 从资产 extra（JSON）读取 dns.whois.expiry。
func whoisExpiryFromExtra(extra string) string {
	if extra == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(extra), &m) != nil {
		return ""
	}
	dns, ok := m["dns"].(map[string]any)
	if !ok {
		return ""
	}
	wi, ok := dns["whois"].(map[string]any)
	if !ok {
		return ""
	}
	v, _ := wi["expiry"].(string)
	return v
}

// exposureSummary 从暴露面 JSON 提取简短摘要（首条 note，最多 80 字符）。
func exposureSummary(exposureJSON string) string {
	type hit struct {
		Path string `json:"path"`
		Note string `json:"note"`
	}
	var items []hit
	if json.Unmarshal([]byte(exposureJSON), &items) != nil || len(items) == 0 {
		return ""
	}
	names := make([]string, 0, len(items))
	for _, it := range items {
		names = append(names, it.Note+"("+it.Path+")")
	}
	s := strings.Join(names, ", ")
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return s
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
	case "exposure":
		return "🚨 暴露面"
	}
	return t
}

// LogRequest 供 HTTP 层打印 API 访问日志。
// publishEvents v6.17.0 事件降噪推送：
//  ① 抖动抑制（settings alert_flap_dedup_min，默认 0=关）——同 project+type+asset_key
//    在窗口内已有事件时本条只落库不推送（CDN 轮换 IP 导致的
//    removed/back 反复刷屏）；
//  ② 静默时段（settings alert_quiet_hours，如 "23:00-08:00"，空=关）——窗口内
//    全部事件只落库不推送；
//  ③ 同根域摘要合并——同根域可推送事件 >3 条时合并为一条计数摘要
//    （"根域 x.com：新增 3、下线 2"），小量变动仍逐条推送保留细节。
func (p *Pipeline) publishEvents(proj *model.Project, events []*model.AssetEvent, hostRoots map[string]string) {
	if len(events) == 0 {
		return
	}
	flapMin := 0
	if v, _ := p.Store.GetSetting("alert_flap_dedup_min"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			flapMin = n
		}
	}
	if quietHoursNow(p.Store) {
		return // 静默时段：只落库不推送
	}
	keep := make([]bool, len(events))
	for i, ev := range events {
		if flapMin > 0 && ev.AssetKey != "" &&
			p.Store.HasRecentEventWithin(proj.ID, ev.Type, ev.AssetKey, time.Duration(flapMin)*time.Minute) {
			continue // 抖动：本条只落库
		}
		keep[i] = true
	}
	// 按根域分组（保序）；Root 无法归属时回退用 Host 本身。
	type evGroup struct {
		root string
		idx  []int
	}
	order := []string{}
	groups := map[string]*evGroup{}
	for i, ev := range events {
		if !keep[i] {
			continue
		}
		rk := ev.Host
		if r, ok := hostRoots[ev.Host]; ok && r != "" {
			rk = r
		}
		g := groups[rk]
		if g == nil {
			g = &evGroup{root: rk}
			groups[rk] = g
			order = append(order, rk)
		}
		g.idx = append(g.idx, i)
	}
	for _, rk := range order {
		g := groups[rk]
		if len(g.idx) <= 3 {
			for _, i := range g.idx {
				ev := events[i]
				notify.Publish(notify.KindEvent, proj.Name, eventLabel(ev.Type)+" "+ev.Detail)
			}
			continue
		}
		counts := map[string]int{}
		typeOrder := []string{}
		for _, i := range g.idx {
			t := events[i].Type
			if _, seen := counts[t]; !seen {
				typeOrder = append(typeOrder, t)
			}
			counts[t]++
		}
		parts := ""
		for _, t := range typeOrder {
			if parts != "" {
				parts += "、"
			}
			parts += eventLabel(t) + " " + strconv.Itoa(counts[t])
		}
		notify.Publish(notify.KindEvent, proj.Name, "["+rk+"] "+parts)
	}
}

// quietHoursNow 读取 alert_quiet_hours（"HH:MM-HH:MM"，支持跨午夜）并判断当前是否
// 处于静默时段。空或解析失败→不静默。
func quietHoursNow(st *store.Store) bool {
	v, _ := st.GetSetting("alert_quiet_hours")
	parts := strings.SplitN(strings.TrimSpace(v), "-", 2)
	if len(parts) != 2 {
		return false
	}
	from, err1 := time.Parse("15:04", strings.TrimSpace(parts[0]))
	to, err2 := time.Parse("15:04", strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil {
		return false
	}
	cur := time.Now().Hour()*60 + time.Now().Minute()
	fm := from.Hour()*60 + from.Minute()
	tm := to.Hour()*60 + to.Minute()
	if fm == tm {
		return false
	}
	if fm < tm {
		return cur >= fm && cur < tm
	}
	return cur >= fm || cur < tm
}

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

// api_import.go — 批量导入手工资产 API（自 api_extra.go v6.13.3 拆分）：
// 形态解析 / 泛解析过滤 / 项目资产去重 / 存活验证（后台）与项目字典词条提取。
package web

import (
	"sync"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zichan/internal/collect"
	"zichan/internal/model"
	"zichan/internal/notify"
)

// probeTarget 待存活验证的导入条目（host:port 已剥离端口尾巴）。
type probeTarget struct {
	host string // 域名或 IP 本身
	isIP bool
	root string // 归属根（IP = 自身；域名 = 按目标串推断）
}

// splitProbeTargets 把待验证条目拆成探测目标列表（域名 / 裸 IP，去重）。
func splitProbeTargets(entries []model.Asset) []probeTarget {
	seen := map[string]bool{}
	var out []probeTarget
	for _, a := range entries {
		raw := a.Host
		if raw == "" {
			raw = a.IP
		}
		raw = collect.SanitizeHost(raw)
		if raw == "" {
			continue
		}
		host, _, isIP, _ := collect.SplitHostPort(raw)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		t := probeTarget{host: host, isIP: isIP}
		if isIP {
			t.root = host
		} else {
			t.root = importRootFor(host, "")
		}
		out = append(out, t)
	}
	return out
}

// importDictWords 从导入资产（与项目已扫出资产去重后的新条目）提取子域前缀词条（v6.5 需求②）：
// 对每个主机名逐级剥离，产出所有前缀层级，适配三 / 四 / 五级等任意层级域名。
// 例：a.b.example.com（根 example.com）→ [a.b.example.com, a.b.example, a.b, a]；
// 无法确定根时保留最后两段作为根、其余层级全量产出。
func importDictWords(entries []model.Asset) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range entries {
		h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Host)), ".")
		if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
			continue
		}
		labels := strings.Split(h, ".")
		// 根段数判定：目标串（Root 为其清洗产物）里能命中的最长后缀；找不到按 2 段兜底。
		rootLabels := 2
		for n := 2; n <= len(labels); n++ {
			cand := strings.Join(labels[len(labels)-n:], ".")
			if strings.Contains(a.Root, cand) {
				rootLabels = n
				break
			}
		}
		for cut := len(labels) - rootLabels; cut >= 1; cut-- {
			prefix := strings.Join(labels[:cut], ".")
			if !seen[prefix] {
				seen[prefix] = true
				out = append(out, prefix)
			}
		}
	}
	return out
}

// mergeDictWords 合并既有词条与新词条（保序去重，新词条追加尾部，上限 5000 防膨胀）。
func mergeDictWords(prev, added []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(prev)+len(added))
	for _, w := range prev {
		if w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	for _, w := range added {
		if w != "" && !seen[w] {
			seen[w] = true
			out = append(out, w)
		}
	}
	if len(out) > 5000 {
		out = out[:5000]
	}
	return out
}

// handleImportAssets POST /api/projects/{id}/assets/import
// body: {"raw": "a.example.com\nb.example.com,1.2.3.4\nhttps://c.example.com:8443/"}
// 域名条目尝试 DNS 解析补 IP（整体限时 10 秒，失败不阻塞、按纯域名入库）；
// 解析 IP 全部落于根域泛解析池的条目按泛解析产物丢弃。
func (s *Server) handleImportAssets(w http.ResponseWriter, r *http.Request) {
	p, err := s.Store.GetProject(pathID(r))
	if writeStoreErr(w, err) {
		return
	}
	var body importPayload
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "请求体不是合法 JSON: "+err.Error())
		return
	}
	tokens := splitImportTokens(body.Raw)
	if len(tokens) == 0 {
		writeErr(w, 400, "没有可导入的内容")
		return
	}
	if len(tokens) > 5000 {
		writeErr(w, 400, "单次导入上限 5000 条，请分批导入")
		return
	}
	resolver := net.DefaultResolver
	// 逐条解析形态；域名补 DNS（整体限时，超时后剩余域名按纯域名入库）。
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	assets := make([]model.Asset, 0, len(tokens))
	ipsByHost := map[string][]string{}
	skipped, parsed := 0, 0
	for _, tok := range tokens {
		a, ok := parseImportEntry(tok)
		if !ok {
			skipped++
			continue
		}
		parsed++
		if a.Host == "" {
			a.Root = a.IP // 纯 IP / IP:端口：root 即 IP 本身
		} else {
			a.Root = importRootFor(a.Host, p.TargetsRaw)
		}
		assets = append(assets, a)
	}
	// v6.16.0: concurrent DNS completion (8 workers) - the first loop resolved
	// serially, a slow resolver starved the 10s budget for large imports.
	hosts := make([]string, 0, len(assets))
	for i := range assets {
		if assets[i].Host != "" && assets[i].IP == "" {
			hosts = append(hosts, assets[i].Host)
		}
	}
	if len(hosts) > 0 && ctx.Err() == nil {
		var mu sync.Mutex
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, h := range hosts {
			if ctx.Err() != nil {
				break
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(h string) {
				defer wg.Done()
				defer func() { <-sem }()
				if addrs, err := resolver.LookupIPAddr(ctx, h); err == nil {
					seen := map[string]bool{}
					for _, ad := range addrs {
						ip := ad.IP.String()
						if !seen[ip] {
							seen[ip] = true
							mu.Lock()
							ipsByHost[h] = append(ipsByHost[h], ip)
							mu.Unlock()
						}
					}
				}
			}(h)
		}
		wg.Wait()
	}
	if parsed == 0 {
		writeErr(w, 400, "全部内容都无法识别为域名 / IP / URL")
		return
	}
	// 泛解析过滤：解析 IP 全部落于 <随机>.<root> 泛解析池 → 视为泛解析产物丢弃。
	wcCache := map[string][]string{}
	kept := make([]model.Asset, 0, len(assets))
	wildcard := 0
	seenEntry := map[string]bool{}
	for i := range assets {
		a := &assets[i]
		if a.Host != "" && hostIPsAllWildcard(a.Host, a.Root, ipsByHost[a.Host], resolver, wcCache, r.Context()) {
			wildcard++
			continue
		}
		// 同批去重：仅保留第一份，重复条目不计入 skipped（用户视角是同一条资产）。
		ek := a.Host + "|" + a.IP + "|" + strconv.Itoa(a.Port) + "|" + a.Service
		if seenEntry[ek] {
			continue
		}
		seenEntry[ek] = true
		kept = append(kept, *a)
	}
	// v6.5 需求①：与当前项目已扫出资产去重——
	// 域名条目（无端口尾巴）按 host 级去重（扫描入库为「一行一 IP」展开形态，
	// host 已存在即视为重复）；带端口 / IP 条目按精确键（host|port|ip|service）去重。
	var domainHosts []string
	for i := range kept {
		if a := &kept[i]; a.Host != "" && a.Port == 0 {
			domainHosts = append(domainHosts, a.Host)
		}
	}
	totalKept := len(kept)
	existingHosts, err := s.Store.ExistsHosts(p.ID, domainHosts)
	if err != nil {
		writeErr(w, 500, "读取项目已有资产失败: "+err.Error())
		return
	}
	existing, err := s.Store.GetAssetsByKeys(p.ID, keysOf(kept))
	if err != nil {
		writeErr(w, 500, "读取项目已有资产失败: "+err.Error())
		return
	}
	var fresh []model.Asset
	for _, a := range kept {
		if a.Host != "" && a.Port == 0 {
			if existingHosts[a.Host] {
				continue // 域名已扫出过：重复
			}
		} else if _, dup := existing[a.Host+"|"+strconv.Itoa(a.Port)+"|"+a.IP+"|"+a.Service]; dup {
			continue // 精确键已存在：重复
		}
		fresh = append(fresh, a)
	}
	kept = fresh
	existingDedup := totalKept - len(kept) // 与项目已有资产去重掉的条数
	// 入库：域名条目按「一行一 IP」展开（与扫描资产粒度一致）；无解析结果的域名保持纯域名行。
	var entries []model.Asset
	for _, a := range kept {
		if ips := ipsByHost[a.Host]; a.Host != "" && len(ips) > 0 {
			for _, ip := range ips {
				e := a
				e.IP = ip
				entries = append(entries, e)
			}
		} else {
			entries = append(entries, a)
		}
	}
	added, err := s.Store.ImportDomains(p.ID, entries)
	if err != nil {
		writeErr(w, 500, "导入失败: "+err.Error())
		return
	}
	// v6.5 需求②：把去重后新条目的子域前缀合并进项目导入字典（重扫时叠加扫描）。
	if newWords := importDictWords(kept); len(newWords) > 0 {
		prev, _ := s.Store.GetImportDict(p.ID)
		if merged := mergeDictWords(prev, newWords); len(merged) > len(prev) {
			if err := s.Store.SetImportDict(p.ID, merged); err != nil {
				fmt.Printf("[导入字典] 写入失败（不影响导入）: %v\n", err)
			}
		}
	}
	s.startImportProbe(p, kept, entries, parsed, added, skipped, wildcard)
	writeJSON(w, 200, map[string]any{
		"parsed": parsed, "imported": len(entries), "added": added,
		"duplicate": len(entries) - added, "skipped": skipped, "wildcard": wildcard,
		"dedup": existingDedup,
		"probe": "background",
	})
}

// startImportProbe 后台存活验证（v6.6.1 自 handler 拆出 goroutine 主体）：
// DNS 解析 + 端口扫描 + HTTP 指纹，产物入库并经 WS 通知；不挂请求 Context，
// 客户端断开不取消，结果仍完整落库。
func (s *Server) startImportProbe(p *model.Project, kept, entries []model.Asset, parsed, added, skipped, wildcard int) {
	notify.Publish(notify.KindLog, p.Name, fmt.Sprintf("手工导入 %d 条，后台存活验证中…", len(kept)))
	go func() {
		pctx, pcancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer pcancel()
		targets := splitProbeTargets(kept)
		hosts := make([]string, 0, len(targets))
		for _, t := range targets {
			if !t.isIP {
				hosts = append(hosts, t.host)
			}
		}
		alive := collect.ProbeHostsAlive(pctx, hosts, 20, 5*time.Second, 2000)
		var probeAssets []model.Asset
		var probeDead int
		for _, t := range targets {
			if pctx.Err() != nil {
				break // 探测超时：剩余条目按原样入库，不再验证
			}
			if t.isIP {
				list, _ := importExpandIP(pctx, p.ID, t.root, []string{t.host})
				probeAssets = append(probeAssets, list...)
				continue
			}
			ips := alive[t.host]
			if len(ips) == 0 {
				probeDead++
				continue // DNS 解析失败 = 不存活，仅保留原始导入条目
			}
			emit := func(host, ip string, port int) {
				a := model.Asset{ProjectID: p.ID, Root: t.root, Host: host, IP: ip, Port: port, Service: collect.ServiceName(port), Source: collect.SrcImport}
				if collect.IsWebPort(port) {
					if assets := collect.ProbeHTTPEndpoint(pctx, host, ip, port, 5*time.Second); len(assets) > 0 {
						a.Scheme, a.Title, a.Server, a.StatusCode = assets[0].Scheme, assets[0].Title, assets[0].Server, assets[0].StatusCode
					}
				}
				probeAssets = append(probeAssets, a)
			}
			portTail, hasPort := importPortTail(kept, t.host)
			for _, ip := range ips {
				if hasPort {
					emit(t.host, ip, portTail) // 导入条目带明确端口：仅验证该端口
					continue
				}
				for _, port := range collect.ProbeTCPPorts(pctx, ip) {
					emit(t.host, ip, port)
				}
			}
		}
		// 探测产物入库（失败不影响导入主流程）。
		_, _ = s.Store.ImportDomains(p.ID, toPtrAssets(probeAssets))
		msg := fmt.Sprintf("导入资产存活验证完成: 新增 %d / 不存活 %d", len(probeAssets), probeDead)
		_ = s.Store.InsertEvent(&model.AssetEvent{
			ProjectID: p.ID, Type: "first_seen",
			Detail: fmt.Sprintf("手工导入 %d 条资产（解析 %d / 新增 %d / 跳过 %d / 泛解析过滤 %d / 探测新增 %d / 不存活 %d）",
				len(entries)+len(probeAssets), parsed, added, skipped, wildcard, len(probeAssets), probeDead),
		})
		notify.Publish(notify.KindLog, p.Name, msg)
	}()
}

// keysOf 取导入条目的资产键列表（与 store.GetAssetsByKeys 的键序一致）。
func keysOf(entries []model.Asset) []model.AssetKey {
	keys := make([]model.AssetKey, 0, len(entries))
	for i := range entries {
		keys = append(keys, entries[i].Key())
	}
	return keys
}

// importPortTail 从导入条目里找指定 host 的显式端口（按 Port 列匹配：
// 导入行的端口在 Port 列、host 恒为裸 host/IP，v6.6.1 修复）。
func importPortTail(entries []model.Asset, host string) (port int, hasPort bool) {
	for i := range entries {
		a := &entries[i]
		if a.Host == host && a.Port > 0 {
			return a.Port, true
		}
	}
	return 0, false
}

// importExpandIP IP 型条目：端口快扫 + HTTP 指纹，产出资产列表。
// raw 带 :port 时直接验证该端口，否则做 TCP 快扫（TopPorts）；整体产物 Source=import。
func importExpandIP(ctx context.Context, projID, root string, raws []string) ([]model.Asset, int) {
	var out []model.Asset
	dead := 0
	for _, raw := range raws {
		ip, p, _, n := collect.SplitHostPort(raw)
		ports := []int{}
		if p != "" {
			ports = []int{n}
		} else {
			ports = collect.ProbeTCPPorts(ctx, ip)
		}
		if len(ports) == 0 {
			dead++
			continue
		}
		for _, port := range ports {
			a := model.Asset{ProjectID: projID, Root: root, Host: ip, IP: ip, Port: port, Service: collect.ServiceName(port), Source: collect.SrcImport}
			if collect.IsWebPort(port) {
				if assets := collect.ProbeHTTPEndpoint(ctx, ip, ip, port, 5*time.Second); len(assets) > 0 {
					a.Scheme, a.Title, a.Server, a.StatusCode = assets[0].Scheme, assets[0].Title, assets[0].Server, assets[0].StatusCode
				}
			}
			out = append(out, a)
		}
	}
	return out, dead
}

// toPtrAssets 值切片转指针切片（store.SetImportDict / ImportDomains 入参形态）。
func toPtrAssets(in []model.Asset) []model.Asset {
	out := make([]model.Asset, 0, len(in))
	for i := range in {
		out = append(out, in[i])
	}
	return out
}

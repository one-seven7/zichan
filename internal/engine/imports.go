// Package engine: import-asset probe orchestration (engine side of the import feature).
// v6.6.1 fixes two defects that made the v6.5 goal unreachable:
//   (1) inherited ports never worked: SanitizeHost strips ":port" tails and the real
//       port lives in a.Port -- inherit directly from a.Port now.
//   (2) probe products all have port>0 while imported base rows are port=0, so the
//       first rescan always marked base rows removed. Base rows are re-emitted from
//       this round's DNS result (domains only when resolved; IP entries always).
package engine

import (
	"context"
	"fmt"
	"sync"
	"time"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// importsProbeLimit caps how many import rows are probed per round (same as store).
const importsProbeLimit = 1000

// probeChunkSize chunks the probe loop so ctx cancellation stays responsive.
const probeChunkSize = 200

// importEntry 一条导入资产的探测归类：host 为探测目标（域名或 IP），
// root 沿用原导入行 Root（基础行避免 Root 变化误报 changed），
// inherited 为该 host 各导入行携带的端口（聚合去重）。
type importEntry struct {
	host      string
	root      string
	isIP      bool
	inherited []int
}

// ProbeImportAssets probes imported assets (DNS + TCP ports + HTTP fingerprint)
// and returns products + re-emitted base rows to merge into this round's asset set.
func (p *Pipeline) ProbeImportAssets(ctx context.Context, proj *model.Project, opt collect.Options) []*model.Asset {
	imported, err := p.Store.ListImportAssets(proj.ID, importsProbeLimit)
	if err != nil {
		logLine(proj.Name, "[导入探测] 读取导入资产失败: "+err.Error())
		return nil
	}
	if len(imported) == 0 {
		return nil
	}
	logLine(proj.Name, fmt.Sprintf("[导入探测] 开始验证导入资产 %d 条（DNS 解析 + 端口扫描）", len(imported)))

	var entries []*importEntry
	entryByHost := make(map[string]*importEntry, len(imported)) // host → 归类条目（原 findEntry 线性扫描改 map，O(n²)→O(n)）
	for _, a := range imported {
		host := collect.SanitizeHost(a.Host)
		if host == "" {
			continue
		}
		_, _, isIP, _ := collect.SplitHostPort(host)
		if e := entryByHost[host]; e != nil {
			// 同 host 的端口行：把端口并入继承列表（去重）。
			if a.Port > 0 && !containsInt(e.inherited, a.Port) {
				e.inherited = append(e.inherited, a.Port)
			}
			continue
		}
		e := &importEntry{host: host, root: a.Root, isIP: isIP}
		if a.Port > 0 {
			e.inherited = append(e.inherited, a.Port)
		}
		entryByHost[host] = e
		entries = append(entries, e)
	}

	// DNS resolve domain entries.
	resolver := collect.NewDNSResolver(maxInt(1, opt.DNSConcurrency), 5*time.Second)
	var domainHosts []string
	for _, e := range entries {
		if !e.isIP {
			domainHosts = append(domainHosts, e.host)
		}
	}
	dnsMap := map[string][]string{}
	if len(domainHosts) > 0 {
		for _, res := range resolver.ResolveMany(ctx, domainHosts, nil) {
			if len(res.IPs) > 0 {
				dnsMap[res.Host] = res.IPs
			}
		}
	}

	// Base rows: keep imported base rows alive across rescans (P0-3 fix).
	var assets []*model.Asset
	for _, e := range entries {
		ips := dnsMap[e.host]
		if e.isIP {
			ips = []string{e.host}
		}
		if len(ips) == 0 {
			continue
		}
		if len(ips) > 3 {
			ips = ips[:3]
		}
		for _, ip := range ips {
			assets = append(assets, &model.Asset{
				ProjectID: proj.ID,
				Root:      e.root,
				Host:      e.host,
				IP:        ip,
				Port:      0,
				Source:    collect.SrcImport,
			})
		}
	}

	// Port probing (chunked, ctx-aware).
	httpSem := make(chan struct{}, maxInt(1, opt.HTTPConcurrency))
	var wg sync.WaitGroup
	var mu sync.Mutex
	addAssets := func(list []*model.Asset) {
		if len(list) == 0 {
			return
		}
		mu.Lock()
		assets = append(assets, list...)
		mu.Unlock()
	}
	for start := 0; start < len(entries); start += probeChunkSize {
		if ctx.Err() != nil {
			break
		}
		end := start + probeChunkSize
		if end > len(entries) {
			end = len(entries)
		}
		for _, e := range entries[start:end] {
			ips := dnsMap[e.host]
			if e.isIP {
				ips = []string{e.host}
			}
			if len(ips) == 0 {
				continue
			}
			if len(ips) > 3 {
				ips = ips[:3]
			}
			for _, ip := range ips {
				ip := ip
				ports := e.inherited
				if len(ports) == 0 {
					ports = collect.ScanPorts(ctx, ip, opt.TopPorts, opt.PortTimeout, opt.PortConcurrency, nil)
				}
				for _, port := range ports {
					wg.Add(1)
					httpSem <- struct{}{}
					go func(host, ip string, port int) {
						defer wg.Done()
						defer func() { <-httpSem }()
						// v6.17.0: probe products carry the real import-row root - the old
					// Root=imports marker made the first rescan emit one-time "changed"
					// events (Root participates in fingerprintChanged).
					addAssets(importPortAsset(ctx, proj.ID, e.root, host, ip, port, opt.HTTPTimeout))
					}(e.host, ip, port)
				}
			}
		}
	}
	wg.Wait()
	if n := len(assets); n > 0 {
		logLine(proj.Name, fmt.Sprintf("[导入探测] 存活验证产出 %d 条（含基础行），已并入本轮扫描集合", n))
	}
	return assets
}

// importPortAsset builds the asset for an open host:port (Source=import).
func importPortAsset(ctx context.Context, projID, root, host, ip string, port int, timeout time.Duration) []*model.Asset {
	a := &model.Asset{
		ProjectID: projID,
		Root:      root,
		Host:      host,
		IP:        ip,
		Port:      port,
		Service:   collect.ServiceName(port),
		Source:    collect.SrcImport,
	}
	if collect.IsWebPort(port) {
		if list := collect.ProbeHTTPEndpoint(ctx, host, ip, port, timeout); len(list) > 0 {
			// v6.16.0 rev2: carry BodyHash too - without it import-sourced web assets
			// never participate in body-hash tamper monitoring even though the probe
			// already fetched the response body (diff requires both hashes non-empty).
			a.Scheme, a.Title, a.Server, a.StatusCode, a.BodyHash = list[0].Scheme, list[0].Title, list[0].Server, list[0].StatusCode, list[0].BodyHash
		}
	}
	return []*model.Asset{a}
}

// maxInt returns the larger of two ints.
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// containsInt 判断列表是否包含指定端口。
func containsInt(list []int, v int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

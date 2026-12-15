// Package engine 实现扫描流水线编排、资产变动对比与定时监控调度器。
package engine

// 导入资产存活验证（v6.5，引擎侧编排）：
// 重扫末段对本项目的导入资产（source 含 import）做 DNS 解析 + TCP 端口扫描 +
// HTTP 指纹探测，产物并入本轮扫描集合参与 diff，从根上消除「导入资产被误判下线」。

import (
	"context"
	"fmt"
	"sync"
	"time"

	"zichan/internal/collect"
	"zichan/internal/model"
)

// importsTargetRoot 导入资产扫描产物的归属根标记（资产 Root=imports，前端列表里独立分组可见）。
const importsTargetRoot = "imports"

// importsProbeLimit 导入资产探测上限（与 store.importsProbeLimit 同口径）。
const importsProbeLimit = 1000

// probeChunkSize 探测分批大小（每批之间检查 ctx，避免大批量导入时无法及时取消）。
const probeChunkSize = 200

// ProbeResult 单条导入资产的探测结果（预留给前端展示导入验证报告）。
type ProbeResult struct {
	Host      string
	IP        string
	IsIP      bool
	Alive     bool     // 域名 DNS 解析成功 / IP 条目直接视为存活
	IPs       []string // 域名解析出的 IP（域名形态）
	OpenPorts []int    // TCP 开放端口（含从导入条目继承的端口尾巴）
}

// ProbeImportAssets 对导入资产（域名/IP 混排）做存活验证 + 端口扫描 + HTTP 指纹。
// 返回本轮探测产物（Root=imports、Source=import），由调用方并入本轮扫描集合。
// 域名：DNS 解析成功 → 继承导入端口 + TopPorts 快扫 → HTTP 指纹；
// IP：TCP 快扫 → HTTP 指纹。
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

	// 按形态归类：域名（strip 端口尾巴）/ 裸 IP / host:port（继承端口）。
	type entry struct {
		host      string
		isIP      bool
		inherited []int // 导入条目自带的端口尾巴
	}
	seen := map[string]bool{}
	var entries []*entry
	for _, a := range imported {
		raw := collect.SanitizeHost(a.Host)
		if raw == "" {
			continue
		}
		host, portStr, isIP, port := collect.SplitHostPort(raw)
		if seen[host+":"+portStr] {
			continue
		}
		seen[host+":"+portStr] = true
		e := &entry{host: host, isIP: isIP}
		if port > 0 {
			e.inherited = []int{port}
		}
		entries = append(entries, e)
	}

	// 1. 域名批量 DNS 解析（复用扫描的解析器并发配置）。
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

	// 2. 逐条探测：域名取解析 IP 扫端口，IP 直接扫端口；再对每个开放端口做 HTTP 指纹。
	var assets []*model.Asset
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
			if len(ips) > 3 {
				ips = ips[:3] // 多 IP 域名截断前 3 个（CDN 场景 IP 众多，避免探测爆炸）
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
						addAssets(importPortAsset(ctx, proj.ID, importsTargetRoot, host, ip, port, opt.HTTPTimeout))
					}(e.host, ip, port)
				}
			}
		}
	}
	wg.Wait()
	if n := len(assets); n > 0 {
		logLine(proj.Name, fmt.Sprintf("[导入探测] 导入资产存活验证产出 %d 条端口资产，已并入本轮扫描集合", n))
	}
	return assets
}

// importPortAsset 对 host:port 产出资产（Source=import）。仅 Web 常见端口做 HTTP
// 指纹探测（非 Web 端口直接记纯端口资产，避免探测爆炸）；HTTP 探测失败时仍产出
// 纯端口资产（端口开放本身即存活证据）；ctx 贯穿探测可及时取消。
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
			a.Scheme, a.Title, a.Server, a.StatusCode = list[0].Scheme, list[0].Title, list[0].Server, list[0].StatusCode
		}
	}
	return []*model.Asset{a}
}

// maxInt 返回较大值（engine 包内复用）。
func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// Package collect - nmap.go 服务指纹识别采集器。
// 优先调用外部 nmap（-sV 服务版本探测，XML 输出解析 product/version/extrainfo）；
// 未安装时降级为内置 TCP banner 抓取（常见服务端口连上后读首行握手数据）。
// 与 subfinder/naabu/httpx 同构的双轨模式（D2）：缺工具不影响核心功能。
package collect

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// SrcNmap 常量与设置键统一在 collect.go 定义；本文件只实现采集器。

// 设置键：截图开关 / 敏感信息检测开关（SetToolNmap 也在 collect.go）。
const (
	SetScreenshotEnable = "screenshot_enabled"
	SetSensitiveEnable  = "sensitive_enabled"
)

// NmapCollector nmap 服务指纹采集器。
type NmapCollector struct{}

// Name 实现 Collector。
func (n *NmapCollector) Name() string { return SrcNmap }

// nmapService nmap XML port/service 结构（取所需字段）。
type nmapService struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
	OSType    string `xml:"ostype,attr"`
}

// nmapXML nmap -oX - 输出结构（仅取所需字段）。
type nmapXML struct {
	Hosts []struct {
		Addresses []struct {
			Addr     string `xml:"addr,attr"`
			AddrType string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []struct {
			PortID   int `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service nmapService `xml:"service"`
		} `xml:"port"`
	} `xml:"host"`
}

// nmapFingerprint 拼装指纹字符串（product version (extrainfo) [ostype]）。
func nmapFingerprint(svc nmapService) string {
	parts := []string{}
	if svc.Product != "" {
		parts = append(parts, svc.Product)
	}
	if svc.Version != "" {
		parts = append(parts, svc.Version)
	}
	if svc.ExtraInfo != "" {
		parts = append(parts, "("+svc.ExtraInfo+")")
	}
	if svc.OSType != "" {
		parts = append(parts, "["+svc.OSType+"]")
	}
	return strings.Join(parts, " ")
}

// Collect 实现 Collector：对目标全部开放 IP 做服务指纹识别，产出带 fingerprint 的端口资产。
func (n *NmapCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if len(tgt.IPs) == 0 {
		return nil, nil
	}
	if path := externalNmap(opt); path != "" {
		opt.Logf("[nmap] 调用外部 nmap，识别 %d 个 IP 的服务指纹", len(tgt.IPs))
		assets, err := n.runExternal(ctx, path, proj, tgt, opt)
		if err != nil {
			// v6.7.0：外部 nmap 执行失败时回退内置 banner 抓取——原先整源丢弃
			//（如 -p 参数异常、XML 解析失败），指纹能力直接消失。
			opt.Logf("[nmap] 外部 nmap 失败（%v），回退内置 banner 抓取", err)
			return n.runBanner(ctx, proj, tgt, opt)
		}
		return assets, nil
	}
	opt.Logf("[nmap] 外部 nmap 不可用，降级内置 banner 抓取（可在设置页配置 tool_nmap）")
	return n.runBanner(ctx, proj, tgt, opt)
}

// nmapCheckOnce / nmapUsable PATH 命中的 nmap 身份校验（--version，缓存一次）。
var (
	nmapCheckOnce sync.Once
	nmapUsable    bool
)

// externalNmap 返回可用的外部 nmap 路径（设置显式配置直接信任，PATH 命中校验 --version）。
func externalNmap(opt Options) string {
	if path, _ := opt.ToolPath(SetToolNmap); path != "" {
		return path
	}
	path := LookPath("nmap")
	if path == "" {
		return ""
	}
	nmapCheckOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "--version").CombinedOutput()
		if err == nil && strings.Contains(strings.ToLower(string(out)), "nmap version") {
			nmapUsable = true
		}
	})
	if nmapUsable {
		return path
	}
	return ""
}

// hostForIPIn 目标内 IP 对应 host（IP 目标返回 IP 本身，域名目标留空由引擎反查）。
func hostForIPIn(tgt *Target, ip string) string {
	if tgt.IsIP {
		return tgt.Root
	}
	return ""
}

// nmapTruncStr 截断字符串（nmap 错误信息用；truncStr 已在 oneforall.go 存在）。
func nmapTruncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// runExternal 调用外部 nmap -sV：stdin 传 IP 列表（-iL -），XML 输出解析指纹。
func (n *NmapCollector) runExternal(ctx context.Context, path string, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	// v6.6.1：-p 参数改用 a-b 区段折叠（原逐个逗号拼接在全端口 port_range 下
	// 超出单参数长度上限，外部 nmap 必然启动失败）。
	args := []string{"-sV", "--open", "-Pn", "-T3",
		"-p", collapsePortRanges(opt.TopPorts), "-iL", "-", "-oX", "-",
		"--host-timeout", "120s"}
	cmd := exec.CommandContext(cctx, path, args...)
	// v6.6.1：WaitDelay 保证超时后子进程树握住管道时 Run 仍可收敛。
	cmd.WaitDelay = 10 * time.Second
	cmd.Stdin = strings.NewReader(strings.Join(tgt.IPs, "\n") + "\n")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("nmap 执行失败: %w (%s)", err, nmapTruncStr(stderr.String(), 200))
	}
	var parsed nmapXML
	if err := xml.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return nil, fmt.Errorf("nmap XML 解析失败: %w", err)
	}
	var assets []*model.Asset
	for _, h := range parsed.Hosts {
		ip := ""
		for _, a := range h.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = a.Addr
				break
			}
		}
		if ip == "" {
			continue
		}
		for _, p := range h.Ports {
			if p.State.State != "open" {
				continue
			}
			fp := nmapFingerprint(p.Service)
			if fp == "" {
				continue
			}
			a := newBaseAsset(proj.ID, tgt.Root)
			a.Host = hostForIPIn(tgt, ip)
			a.IP = ip
			a.Port = p.PortID
			a.Service = ServiceName(p.PortID)
			a.Fingerprint = fp
			a.Source = SrcNmap
			assets = append(assets, a)
		}
	}
	opt.Logf("[nmap] %s 指纹识别完成，命中 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// bannerPorts 值得抓 banner 的常见服务端口（内置降级模式用；web 端口交给 httpx）。
var bannerPorts = map[int]string{
	21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 110: "POP3",
	143: "IMAP", 465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
	1080: "SOCKS", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP",
	5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 11211: "Memcached",
	27017: "MongoDB", 9200: "Elasticsearch", 2181: "ZooKeeper", 5672: "RabbitMQ",
}

// grabBanner 连接端口读取首包数据（3s 连接 + 2s 读超时）。
// FTP/SMTP/POP3/IMAP/Telnet 服务主动推欢迎语；其余发 HEAD 请求触发响应。
func grabBanner(ctx context.Context, ip string, port int) string {
	d := net.Dialer{Timeout: 3 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	switch port {
	case 21, 23, 25, 110, 143, 465, 587, 993, 995:
		// 主动推 banner 的服务，无需写入。
	default:
		_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
	}
	buf := make([]byte, 512)
	n, err := io.ReadFull(conn, buf)
	if err != nil && n == 0 {
		return ""
	}
	s := strings.TrimSpace(string(buf[:n]))
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// runBanner 内置降级：TCP 连接读取服务首包 banner（并发 8）。
func (n *NmapCollector) runBanner(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	type job struct {
		ip   string
		port int
	}
	var jobs []job
	for _, ip := range tgt.IPs {
		for port := range bannerPorts {
			jobs = append(jobs, job{ip, port})
		}
	}
	var mu sync.Mutex
	var assets []*model.Asset
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, j := range jobs {
		select {
		case <-ctx.Done():
			wg.Wait()
			return assets, nil
		case sem <- struct{}{}:
		}
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			defer func() { <-sem }()
			banner := grabBanner(ctx, j.ip, j.port)
			if banner == "" {
				return
			}
			a := newBaseAsset(proj.ID, tgt.Root)
			a.Host = hostForIPIn(tgt, j.ip)
			a.IP = j.ip
			a.Port = j.port
			a.Service = ServiceName(j.port)
			a.Fingerprint = banner
			a.Source = SrcNmap
			mu.Lock()
			assets = append(assets, a)
			mu.Unlock()
		}(j)
	}
	wg.Wait()
	opt.Logf("[nmap] %s banner 抓取完成，命中 %d 条", tgt.Root, len(assets))
	return assets, nil
}

// RunNmapSource 运行 nmap 指纹源：enabled 启用或外部 nmap 可用时执行；
// 都不满足时静默返回 nil（不影响主流程）。
func RunNmapSource(ctx context.Context, proj *model.Project, tgt *Target, enabled []string, opt Options) ([]*model.Asset, error) {
	use := false
	for _, name := range enabled {
		if name == SrcNmap {
			use = true
			break
		}
	}
	// 未显式启用但 PATH/tool_nmap 命中：自动叠加指纹（零成本的增量信息）。
	if !use && externalNmap(opt) == "" {
		return nil, nil
	}
	if len(tgt.IPs) == 0 {
		return nil, nil
	}
	nc := &NmapCollector{}
	return nc.Collect(ctx, proj, tgt, opt)
}
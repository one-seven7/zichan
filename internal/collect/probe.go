package collect

// 导入资产存活探测（v6.5）：供「批量导入手工资产」链路复用的轻量探测原语。
// 设计原则：DNS 解析 + TCP 快扫 + HTTP 指纹三步走，全部沿用扫描引擎的
// 并发/超时配置（Options），不引入新的外部依赖，缺工具不影响核心功能。

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
)

// SplitHostPort 拆分 host[:port]；带合法端口尾巴时返回端口，否则 port=0。
// IPv6（冒号多条）不做端口拆分，整体按裸地址处理。
// 返回 (host, 原始端口串, 是否IP, 端口数值)。
func SplitHostPort(s string) (host, portStr string, isIP bool, port int) {
	if strings.Count(s, ":") > 1 { // IPv6
		return s, "", true, 0
	}
	h, p, err := net.SplitHostPort(s)
	if err == nil && p != "" {
		if n, e := strconv.Atoi(p); e == nil && n >= 1 && n <= 65535 {
			return h, p, IsIPv4(h), n
		}
	}
	return s, "", IsIPv4(s), 0
}

// probeHostsLimit 单次导入探测的主机名上限（防御性截断，避免超大导入把请求拖死）。
const probeHostsLimit = 2000

// ProbeHostsAlive 批量 DNS 解析主机名，返回「主机名→IP 列表」（仅解析成功项）。
// 并发度与超时沿用扫描引擎口径；hostLimit>0 时对入参截断。
func ProbeHostsAlive(ctx context.Context, hosts []string, concurrency int, timeout time.Duration, hostLimit int) map[string][]string {
	out := map[string][]string{}
	if len(hosts) == 0 {
		return out
	}
	if hostLimit > 0 && len(hosts) > hostLimit {
		hosts = hosts[:hostLimit]
	}
	r := NewDNSResolver(maxInt(1, concurrency), timeout)
	for _, res := range r.ResolveMany(ctx, hosts, nil) {
		if len(res.IPs) > 0 {
			out[res.Host] = res.IPs
		}
	}
	return out
}

// ProbeTCPPorts 对 IP 做快速 TCP 端口探测（导入链路轻量口径：TopPorts + 超时 1s + 并发 100）。
func ProbeTCPPorts(ctx context.Context, ip string) []int {
	return ScanPorts(ctx, ip, TopPorts, 1000*time.Millisecond, 100, nil)
}

// webProbePorts 值得做 HTTP 指纹探测的端口（与 engine/webPorts 同口径的常用子集；
// 非清单端口直接记纯端口资产，避免「端口数 × 2 协议 × 超时」的探测爆炸）。
var webProbePorts = map[int]bool{
	80: true, 81: true, 443: true, 4443: true, 2053: true, 2083: true, 2087: true,
	2096: true, 8443: true, 8843: true, 9443: true, 10443: true,
	3000: true, 5000: true, 7001: true, 8000: true, 8001: true, 8008: true,
	8080: true, 8081: true, 8083: true, 8088: true, 8090: true, 8181: true,
	8444: true, 8888: true, 8899: true, 9000: true, 9090: true, 9200: true,
	10000: true, 18080: true, 28080: true, 38080: true, 48080: true,
}

// IsWebPort 判断端口是否值得做 HTTP 指纹探测。
func IsWebPort(port int) bool { return webProbePorts[port] }

// probeHTTPOnce 单次 HTTP 探测（跟随跳转），返回 (标题, 服务端, 状态码, body hash)。
// v6.10.0：响应体一次性读取（≤128KB），标题与内容 hash 共用一份数据。
// v6.16.0 fix: request now carries the per-probe ctx deadline - client.Get built a
// context.Background() request so the intended 6-8s per-endpoint bound never applied
// (effective 30s client.Timeout x2 scheme tries); firewalled endpoints slowed
// bulk import probing ~8x.
func probeHTTPOnce(ctx context.Context, client *http.Client, url string) (string, string, int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", "", 0, ""
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; zichan/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, ""
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := readLimited(resp.Body, 128*1024)
	title := readTitle(bytes.NewReader(body), int64(len(body))) // 复用 httpx 的标题提取（含 UTF-8/GBK/Big5 解码）
	server := resp.Header.Get("Server")
	return title, server, resp.StatusCode, SHA1Hex(body)
}

// SHA1Hex 响应体 hash（v6.10.0 内容篡改监控用）。
func SHA1Hex(b []byte) string {
	sum := sha1.Sum(b)
	return hex.EncodeToString(sum[:])
}

// probeSharedClient 探测链路共享 client（v6.10.0：jsfind/旁站/导入循环调用
// 不再每次重建连接池；单次探测超时由调用方 ctx deadline 控制）。
// v6.13.3：补 30s 整体 Timeout 兜底——正常路径 ProbeHTTPEndpoint 自带 ctx 超时
// （默认 6s），但未来新增调用方若传无截止时间的 ctx，ResponseHeaderTimeout 只
// 覆盖响应头阶段，慢速响应体仍可能长期挂起；client.Timeout 无论如何都会切断。
var probeSharedClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, // 资产测绘场景忽略证书校验
		ResponseHeaderTimeout: 10 * time.Second,
		MaxIdleConnsPerHost:   8,
	},
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("停止跟随跳转")
		}
		return nil
	},
}

// ProbeHTTPEndpoint 对 host:port 做 HTTP/HTTPS 双协议探测，返回发现的资产（零或多条）。
// 主机名形态用域名做 Host，IP 形态直接以 IP 访问；TLS 常见端口优先 https，
// 其余非标端口 https 优先尝试（管理后台/中间件多为 https），失败回落 http。
func ProbeHTTPEndpoint(ctx context.Context, host, ip string, port int, timeout time.Duration) []*model.Asset {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	// v6.10.0：共享 client（连接池复用），本次探测的超时由 ctx deadline 控制。
	cctx, ccancel := context.WithTimeout(ctx, timeout)
	defer ccancel()
	client := probeSharedClient
	displayHost := host
	if displayHost == "" {
		displayHost = ip
	}
	// v6.6.1 修复：80/443 也必须显式带端口——原先 port==443 时第一尝试 http://host
	// （实际打到 80）、port==80 时第二尝试 https://host（实际打到 443），返回资产
	// 的 Port 固定为传入端口但响应来自另一端口，标题/scheme 会记错（跨端口错配）。
	portSuffix := ":" + strconv.Itoa(port)
	type schemeTry struct {
		scheme string
		url    string
	}
	var tries []schemeTry
	if port == 80 || port == 443 {
		tries = []schemeTry{{"http", "http://" + displayHost + portSuffix}, {"https", "https://" + displayHost + portSuffix}}
	} else {
		tries = []schemeTry{{"https", "https://" + displayHost + portSuffix}, {"http", "http://" + displayHost + portSuffix}}
	}
	for _, t := range tries {
		select {
		case <-cctx.Done():
			return nil
		default:
		}
		title, server, code, bodyHash := probeHTTPOnce(cctx, client, t.url)
		if code == 0 {
			continue
		}
		a := &model.Asset{
			Host:       host,
			IP:         ip,
			Port:       port,
			Scheme:     t.scheme,
			Title:      title,
			Server:     server,
			StatusCode: code,
			Service:    ServiceName(port),
			BodyHash:   bodyHash,
		}
		return []*model.Asset{a}
	}
	return nil
}

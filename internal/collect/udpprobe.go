package collect

// udpprobe.go — UDP 服务探测（v6.18.0 扩展）。
// 口径（v6.18.0 适配决策）：
//   - open（收到协议响应）→ 入库，service 前缀 `udp/` 区分 TCP 同端口
//     （uk_assets 无 proto 列，避免 UDP 53 覆盖 TCP 53 资产）；
//   - unknown（无响应）→ 不入库（UDP 无响应≠关闭，防误报），仅计入统计；
//   - 不做 filtered 检测（需 NET_RAW，部署代价不对称）。
// 端口清单可配（udp_ports，逗号分隔，仅在内置探针表中生效——无协议探针的
// 端口不探测，防误报）；SSDP 探测默认关（udp_ssdp_probe=1 才启用，仅 1900、
// 单条 M-SEARCH、响应缓冲 4KB 上限——SSDP 探测包可能被当放大攻击媒介）。

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// udpProbeDef 单端口探针定义。
type udpProbeDef struct {
	port    int
	name    string                                     // 服务名（不含 udp/ 前缀）
	payload func() []byte                              // 探测包
	bufSize int                                        // 响应缓冲上限（默认 512）
	gated   string                                     // 非空 = 受该设置键门控（值=1 才探测）
}

// udpProbeDefs 内置探针表（payload 取协议惯例首包；收到任意响应即判 open）。
var udpProbeDefs = []udpProbeDef{
	{53, "dns", func() []byte {
		return []byte{0x4f, 0x4f, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'r', 'o', 'o', 't', 0, 0, 2, 0, 1}
	}, 512, ""},
	{123, "ntp", func() []byte {
		packet := make([]byte, 48)
		packet[0] = 0x1B // Mode3 客户端
		return packet
	}, 512, ""},
	{161, "snmp", func() []byte {
		return []byte{
			0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
			0xa0, 0x1c, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44,
			0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e,
			0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
		}
	}, 512, ""},
	{137, "netbios", func() []byte {
		// NBSTAT (node status) 查询：*\x00 类型 0x21
		return []byte{0x8a, 0x8b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, '*', 0, 0, 0x21, 0, 1}
	}, 512, ""},
	{500, "isakmp", func() []byte {
		// IKE SA init 简化首包（ISAKMP 头 + SA 载荷壳，长度不必完整——有响应即 open）
		return []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x10, 0x02, 0x00, 0, 0, 0, 0x30,
			0, 0, 0, 0x2c, 0, 0, 0, 0x01, 0, 0, 0, 0x04, 0, 0, 0, 0x24,
			0, 0x01, 0x00, 0x02, 0, 0x02, 0x00, 0x02, 0x80, 0x01, 0x00, 0x05}
	}, 512, ""},
	{4500, "natt", func() []byte {
		// NAT-T：non-ESP marker(0) + IKE SA init 壳
		return []byte{0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x10, 0x02, 0x00, 0, 0, 0, 0x30}
	}, 512, ""},
	{1701, "l2tp", func() []byte {
		// L2TP SCCRQ 简化包
		return []byte{0xc8, 0x02, 0, 0x2a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0, 0,
			0, 0, 0, 0, 0x08, 0x01, 0, 0x0a, 1, 2, 3, 4}
	}, 512, ""},
	{3478, "stun", func() []byte {
		// STUN Binding Request（RFC 5389，magic cookie）
		return []byte{0x80, 0x01, 0, 0x48, 0x21, 0x12, 0xa4, 0x42,
			0x72, 0x61, 0x6e, 0x64, 0x4f, 0x4e, 0x42, 0x69, 0x53, 0x54, 0x75, 0x6e}
	}, 512, ""},
	{5060, "sip", func() []byte {
		return []byte("OPTIONS sip:" + "probe" + " SIP/2.0\r\nVia: SIP/2.0/UDP probe\r\nFrom: <sip:probe@zichan>\r\nTo: <sip:probe@zichan>\r\nCall-ID: 1@zichan\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n")
	}, 1024, ""},
	{5353, "mdns", func() []byte {
		// mDNS PTR 查询 _services._dns-sd._udp.local
		q := []byte{0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
			9, '_', 's', 'e', 'r', 'v', 'i', 'c', 'e', 's', 7, '_', 'd', 'n', 's', '-', 's', 'd',
			4, '_', 'u', 'd', 'p', 5, 'l', 'o', 'c', 'a', 'l', 0, 0, 0x0c, 0, 1}
		return q
	}, 512, ""},
	{1900, "ssdp", func() []byte {
		return []byte("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")
	}, 4096, "udp_ssdp_probe"}, // 默认关：SSDP 探测包可能被当放大攻击媒介
}

// ParseUdpPortSpec 解析 udp_ports 设置（逗号分隔 int 列表，去重保序；空 → nil = 全部内置探针）。
func ParseUdpPortSpec(spec string) []int {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for _, f := range strings.Split(spec, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		var p int
		if _, err := fmt.Sscanf(f, "%d", &p); err != nil || p <= 0 || p > 65535 {
			continue
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// buildUDPPlan 组装本轮探测计划：探针表 ∩ 配置清单（空清单 = 全部），SSDP 按门控。
func buildUDPPlan(opt Options) []udpProbeDef {
	allowed := ParseUdpPortSpec(opt.Tools["udp_ports"])
	allowedSet := map[int]bool{}
	for _, p := range allowed {
		allowedSet[p] = true
	}
	ssdpOn := opt.Tools["udp_ssdp_probe"] == "1"
	plan := make([]udpProbeDef, 0, len(udpProbeDefs))
	for _, d := range udpProbeDefs {
		if d.gated != "" && !ssdpOn {
			continue
		}
		if allowed != nil && !allowedSet[d.port] {
			continue
		}
		plan = append(plan, d)
	}
	return plan
}

// RunUDPProbes 并发对一组 IP 做 UDP 服务探测。
// 返回 open 资产（service = udp/<名>）；unknown 计数仅入日志统计不入库。
func RunUDPProbes(ctx context.Context, ips []string, opt Options) []*model.Asset {
	if len(ips) == 0 {
		return nil
	}
	plan := buildUDPPlan(opt)
	if len(plan) == 0 {
		return nil
	}
	sem := make(chan struct{}, maxInt(1, opt.PortConcurrency/10))
	var mu sync.Mutex
	var out []*model.Asset
	openCount, unknownCount := 0, 0
	var wg sync.WaitGroup
	for _, ip := range ips {
		ip := ip
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			for _, d := range plan {
				select {
				case <-ctx.Done():
					return
				default:
				}
				if udpSend(ctx, ip, d.port, d.payload(), 1500*time.Millisecond, d.bufSize) {
					mu.Lock()
					openCount++
					out = append(out, &model.Asset{
						IP:      ip,
						Port:    d.port,
						Service: "udp/" + d.name,
						Source:  SrcPortScan,
					})
					mu.Unlock()
				} else {
					mu.Lock()
					unknownCount++
					mu.Unlock()
				}
			}
		}(ip)
	}
	wg.Wait()
	if len(ips) > 0 {
		opt.Logf("[udp] probes=%d open=%d unknown=%d（unknown 不入库）", len(plan)*len(ips), openCount, unknownCount)
	}
	return out
}

// udpServiceName UDP 端口服务名（udp/ 前缀，与 TCP 同端口区分键序）。
func udpServiceName(p int) string {
	for _, d := range udpProbeDefs {
		if d.port == p {
			return "udp/" + d.name
		}
	}
	return "udp"
}

// udpSend 发送探测包并等响应（任意字节即视为响应）。
func udpSend(ctx context.Context, ip string, port int, packet []byte, timeout time.Duration, bufSize int) bool {
	if bufSize <= 0 {
		bufSize = 512
	}
	deadline := time.Now().Add(timeout)
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)))
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(packet); err != nil {
		return false
	}
	buf := make([]byte, bufSize)
	if _, err := conn.Read(buf); err != nil {
		return false
	}
	return true
}

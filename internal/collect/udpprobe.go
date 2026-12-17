package collect

// udpprobe.go — 常用 UDP 服务探测（v6.7.1）：DNS(53)/NTP(123)/SNMP(161) 三个
// 「有响应即可靠」的协议探测。无响应不记录（UDP 无响应≠关闭，防误报）。
// 纯标准库实现，随端口扫描阶段自动附带（每 IP 最多 3 个探测包）。

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"zichan/internal/model"
)

// RunUDPProbes 并发对一组 IP 做 UDP 服务探测，产出端口资产
//（Source=portscan；service 按端口映射）。调用方（engine）并发编排，本函数
// 内部按 opt.PortConcurrency 限流。
func RunUDPProbes(ctx context.Context, ips []string, opt Options) []*model.Asset {
	if len(ips) == 0 {
		return nil
	}
	sem := make(chan struct{}, maxInt(1, opt.PortConcurrency/10))
	var mu sync.Mutex
	var out []*model.Asset
	var wg sync.WaitGroup
	for _, ip := range ips {
		ip := ip
		wg.Add(1)
		sem <- struct{}{}
		go func(ip string) {
			defer wg.Done()
			defer func() { <-sem }()
			ports := ScanUDPPorts(ctx, ip, 1500*time.Millisecond)
			mu.Lock()
			for _, p := range ports {
				out = append(out, &model.Asset{
					IP:      ip,
					Port:    p,
					Service: udpServiceName(p),
					Source:  SrcPortScan,
				})
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return out
}

// udpServiceName UDP 端口的服务名。
func udpServiceName(p int) string {
	switch p {
	case 53:
		return "domain"
	case 123:
		return "ntp"
	case 161:
		return "snmp"
	}
	return "udp"
}
func ScanUDPPorts(ctx context.Context, ip string, timeout time.Duration) []int {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	var out []int
	for _, p := range []struct {
		port int
		probe func(context.Context, string, time.Duration) bool
	}{
		{53, udpDNSProbe},
		{123, udpNTPProbe},
		{161, udpSNMPProbe},
	} {
		select {
		case <-ctx.Done():
			return out
		default:
		}
		if p.probe(ctx, ip, timeout) {
			out = append(out, p.port)
		}
	}
	return out
}

// udpDNSProbe DNS 探测：发一个 root/NS 查询包，收到任意 DNS 响应即开放。
func udpDNSProbe(ctx context.Context, ip string, timeout time.Duration) bool {
	packet := []byte{0x4f, 0x4f, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 4, 'r', 'o', 'o', 't', 0, 0, 2, 0, 1}
	return udpSend(ctx, ip, 53, packet, timeout)
}

// udpNTPProbe NTP 探测：Mode3 客户端包（48 字节，LI/VN/Mode=0x1B）。
func udpNTPProbe(ctx context.Context, ip string, timeout time.Duration) bool {
	packet := make([]byte, 48)
	packet[0] = 0x1B
	return udpSend(ctx, ip, 123, packet, timeout)
}

// udpSNMPProbe SNMP v2c GET public.1.3.6.1.2.1.1.1.0（sysDescr）。
func udpSNMPProbe(ctx context.Context, ip string, timeout time.Duration) bool {
	packet := []byte{
		0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, 'p', 'u', 'b', 'l', 'i', 'c',
		0xa0, 0x1c, 0x02, 0x04, 0x11, 0x22, 0x33, 0x44,
		0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e,
		0x30, 0x0c, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
	}
	return udpSend(ctx, ip, 161, packet, timeout)
}

func udpSend(ctx context.Context, ip string, port int, packet []byte, timeout time.Duration) bool {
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
	buf := make([]byte, 512)
	if _, err := conn.Read(buf); err != nil {
		return false
	}
	return true
}

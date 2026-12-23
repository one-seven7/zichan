// dnsquery.go 极简 UDP DNS 查询客户端（仅 A 记录 + CNAME）。
//
// 为什么不用 net.Resolver（LookupCNAME/LookupIPAddr）：
// 标准库的并发 DNS 查询存在 lane 死锁窗口——goLookupIPCNAMEOrder 用
// dnsWaitGroup.Add/Done + lane channel 收发查询结果，当计数器恰好在
// 0→1 交替的瞬间（容器实测：hosts 数万、并发 20，必现），查询
// goroutine 会既不发送 DNS 包也不写 lane 就退出，等待方永远阻塞在
// `<-lane`（无超时、ctx 无效），单个查询卡死整个解析阶段（扫描停摆）。
// 本文件自实现单包 UDP 查询：串行、确定性超时、无 goroutine/channel，
// 从机制上绕开该死锁；截断（TC）/异常时返回错误由调用方回退系统解析器。
package collect

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// dnsTypeA / dnsTypeCNAME DNS 查询类型。
const (
	dnsTypeA     = 1
	dnsTypeCNAME = 5
	dnsTypeAAAA  = 28 // v6.7.1：IPv6 地址记录
)

// dnsQueryTimeout 单次 UDP 查询超时（比系统解析器默认的 5 秒更快失败）。
const dnsQueryTimeout = 3 * time.Second

// fallbackDNSServers resolv.conf 不可用/无有效项时的兜底解析服务器。
var fallbackDNSServers = []string{"223.5.5.5", "119.29.29.29", "8.8.8.8"}

var (
	dnsServersOnce sync.Once
	dnsServers     []string
)

// localDNSServers 读取 /etc/resolv.conf 的 nameserver 列表（按出现顺序）。
// Linux/容器环境专属；读不到或为空时用 fallbackDNSServers 兜底。
func localDNSServers() []string {
	dnsServersOnce.Do(func() {
		data, err := os.ReadFile("/etc/resolv.conf")
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if i := strings.IndexAny(line, "#;"); i >= 0 {
					line = strings.TrimSpace(line[:i])
				}
				if rest, ok := strings.CutPrefix(line, "nameserver"); ok {
					ns := strings.TrimSpace(rest)
					if ns != "" && net.ParseIP(ns) != nil {
						dnsServers = append(dnsServers, ns)
					}
				}
			}
		}
		if len(dnsServers) == 0 {
			dnsServers = fallbackDNSServers
		}
	})
	return dnsServers
}

// dnsAnswer 一次查询解析出的应答（A 记录 IP 列表 + 首个 CNAME）。
type dnsAnswer struct {
	IPs   []string
	CNAME string
}

// dnsErrNoAnswer 查询无有效答案（NXDOMAIN/SERVFAIL 等 rcode 异常，
// 属确定性答案，调用方按未解析处理、无需换服务器重试）。
var dnsErrNoAnswer = errors.New("dns: no answer")

// LookupCNAME 查询主机 CNAME（UDP 客户端，逐本地服务器尝试，单次 ≤1s，
// 失败/无 CNAME 返回空串；末尾点号已去除）。v6.17.0 子域名接管检测用。
func LookupCNAME(ctx context.Context, host string) string {
	for _, ns := range localDNSServers() {
		if ctx.Err() != nil {
			return ""
		}
		actx, cancel := context.WithTimeout(ctx, time.Second)
		ans, err := dnsQueryOnce(actx, ns, host, dnsTypeCNAME)
		cancel()
		if err == nil && ans.CNAME != "" {
			return strings.TrimSuffix(ans.CNAME, ".")
		}
	}
	return ""
}

// dnsQueryOnce 组包发送一次 UDP 查询并解析应答（单发，不跟随 CNAME——
// 链路跟随与服务器切换统一由 resolveSelfUDP 编排）。
// 返回值语义：err==nil 且 IPs 为空时可能携带 CNAME（调用方跟链）；
// dnsErrNoAnswer 表示 rcode 异常的确定性无答案；TC（截断）返回截断错误，
// 由调用方回退系统解析器；其余错误（超时/网络）可换服务器重试。
// server 可为纯 IP（自动补 53 端口）或已带端口的 "ip:port"。
// v6.16.0: takes ctx - per-attempt deadline derives from it so a cancelled scan
// stops issuing UDP attempts immediately.
func dnsQueryOnce(ctx context.Context, server, host string, qtype uint16) (dnsAnswer, error) {
	var ans dnsAnswer
	if err := ctx.Err(); err != nil {
		return ans, err
	}
	query, id, err := buildDNSQuery(host, qtype)
	if err != nil {
		return ans, err
	}
	// attempt deadline: min(dnsQueryTimeout, remaining ctx budget)
	timeout := dnsQueryTimeout
	if d, ok := ctx.Deadline(); ok {
		if rem := time.Until(d); rem < timeout {
			timeout = rem
		}
	}
	if timeout <= 0 {
		return ans, context.Canceled
	}
	addr := server
	if _, _, err := net.SplitHostPort(server); err != nil {
		addr = net.JoinHostPort(server, "53")
	}
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return ans, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err = conn.Write(query); err != nil {
		return ans, err
	}
	buf := make([]byte, 1500)
	// 忽略 ID 不符的迟到包（前一次查询的响应），直到超时。
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return ans, err
		}
		if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != id {
			continue // 迟到/无关包：忽略并继续等本 ID 的应答
		}
		return parseDNSAnswer(buf[:n])
	}
}

// buildDNSQuery 构造 DNS 查询报文（RD=1，单问题，无 EDNS0）。
func buildDNSQuery(host string, qtype uint16) ([]byte, uint16, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return nil, 0, dnsErrNoAnswer
	}
	buf := make([]byte, 0, 12+len(host)+6)
	id := uint16(rand.Intn(0xffff))
	var h [12]byte
	binary.BigEndian.PutUint16(h[0:2], id)
	h[2] = 0x01 // RD（期望递归）
	binary.BigEndian.PutUint16(h[4:6], 1) // QDCOUNT=1
	buf = append(buf, h[:]...)
	// QNAME：按 "." 切标签，len+data。
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return nil, 0, dnsErrNoAnswer
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0) // 根标签
	var t [4]byte
	binary.BigEndian.PutUint16(t[0:2], qtype)
	binary.BigEndian.PutUint16(t[2:4], 1) // IN
	buf = append(buf, t[:]...)
	return buf, id, nil
}

// parseDNSAnswer 解析 DNS 应答：TC 校验、RCODE 校验、提取 A 记录与首个 CNAME。
func parseDNSAnswer(msg []byte) (dnsAnswer, error) {
	var ans dnsAnswer
	if len(msg) < 12 {
		return ans, errors.New("dns: short message")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x0200 != 0 {
		return ans, errors.New("dns: truncated") // TC：回退系统解析器
	}
	if rc := flags & 0x000f; rc != 0 {
		return ans, dnsErrNoAnswer // NXDOMAIN/SERVFAIL 等
	}
	qd, an := int(binary.BigEndian.Uint16(msg[4:6])), int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ { // 跳过 question 区
		_, n, err := skipDNSName(msg, off)
		if err != nil {
			return ans, err
		}
		off = n + 4
	}
	for i := 0; i < an && off+10 <= len(msg); i++ {
		_, n, err := readDNSName(msg, off)
		if err != nil {
			return ans, err
		}
		off = n
		rt := binary.BigEndian.Uint16(msg[off : off+2])
		rdl := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdl > len(msg) {
			break
		}
		rd := msg[off : off+rdl]
		off += rdl
		switch {
		case rt == dnsTypeA && rdl == 4:
			ans.IPs = append(ans.IPs, net.IP(rd).String())
		case rt == dnsTypeAAAA && rdl == 16: // v6.7.1：AAAA 记录
			ans.IPs = append(ans.IPs, net.IP(rd).String())
		case rt == dnsTypeCNAME && ans.CNAME == "":
			// CNAME 的 RDATA 是（可能压缩的）域名，从 rdata 起点读取。
			if name, _, err := readDNSName(msg, off-rdl); err == nil && name != "" {
				ans.CNAME = name
			}
		}
	}
	return ans, nil
}

// skipDNSName 跳过 msg[off:] 起的一个（可能压缩的）域名，返回下一偏移。
func skipDNSName(msg []byte, off int) (string, int, error) {
	return readDNSName(msg, off)
}

// readDNSName 读取 msg[off:] 起的域名（处理压缩指针，跳数上限防环）。
func readDNSName(msg []byte, off int) (string, int, error) {
	var sb strings.Builder
	jumps := 0
	next := -1 // 指针之后的第一个字节偏移（调用方继续读 record 用）
	for {
		if off >= len(msg) {
			return "", 0, errors.New("dns: name out of range")
		}
		l := int(msg[off])
		switch {
		case l == 0:
			off++
			if next < 0 {
				next = off
			}
			return strings.TrimSuffix(sb.String(), "."), next, nil
		case l&0xC0 == 0xC0: // 压缩指针
			if off+1 >= len(msg) {
				return "", 0, errors.New("dns: bad pointer")
			}
			ptr := int(l&0x3F)<<8 | int(msg[off+1])
			if next < 0 {
				next = off + 2
			}
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("dns: pointer loop")
			}
			off = ptr
		default:
			if l > 63 || off+1+l > len(msg) {
				return "", 0, errors.New("dns: bad label")
			}
			sb.Write(msg[off+1 : off+1+l])
			sb.WriteByte('.')
			off += 1 + l
		}
	}
}

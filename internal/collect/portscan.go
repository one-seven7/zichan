package collect

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"sync"
	"time"

	"zichan/internal/model"
)

// PortScanCollector 内置 TCP 端口扫描采集器。
type PortScanCollector struct{}

// Name 实现 Collector。
func (p *PortScanCollector) Name() string { return SrcPortScan }

// serviceNames 常见端口服务映射。
var serviceNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 81: "http", 88: "kerberos", 110: "pop3", 111: "rpc",
	135: "msrpc", 139: "netbios", 143: "imap", 389: "ldap", 443: "https",
	445: "smb", 465: "smtps", 500: "isakmp", 515: "printer", 523: "db2",
	548: "afp", 554: "rtsp", 587: "smtp", 631: "ipp", 636: "ldaps",
	873: "rsync", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks",
	1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs",
	2082: "http", 2083: "https", 2181: "zookeeper", 2375: "docker", 2376: "docker",
	2379: "etcd", 2380: "etcd", 3000: "http", 3128: "squid", 3306: "mysql",
	3389: "rdp", 3690: "svn", 4443: "https", 4444: "meterpreter", 4848: "glassfish",
	5000: "http", 5432: "postgresql", 5555: "adb", 5601: "kibana", 5672: "rabbitmq",
	5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "k8s", 7001: "weblogic",
	7002: "weblogic", 7180: "http", 8000: "http", 8001: "http", 8008: "http",
	8009: "ajp", 8010: "http", 8020: "http", 8080: "http", 8081: "http",
	8089: "http", 8090: "http", 8161: "activemq", 8443: "https", 8444: "https",
	8500: "consul", 8649: "ganglia", 8848: "nacos", 9000: "http", 9001: "http",
	9042: "cassandra", 9090: "http", 9091: "http", 9092: "kafka", 9200: "elasticsearch",
	9300: "elasticsearch", 9418: "git", 9999: "http", 10000: "http", 11211: "memcached",
	18080: "http", 27017: "mongodb", 28017: "mongodb", 50000: "http", 50070: "hadoop",
	61616: "activemq", 65001: "http",
}

// ServiceName 返回端口对应服务名，未知端口返回 "tcp"。
func ServiceName(port int) string {
	if s, ok := serviceNames[port]; ok {
		return s
	}
	return "tcp"
}

// TopPorts 默认扫描的 Top 端口列表。
var TopPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445,
	465, 500, 515, 548, 554, 587, 631, 636, 873, 990, 993, 995, 1080, 1433,
	1521, 1723, 1883, 2049, 2082, 2083, 2181, 2375, 2376, 2379, 2380, 3000,
	3128, 3306, 3389, 3690, 4443, 4444, 4848, 5000, 5432, 5555, 5601, 5672,
	5900, 5984, 6379, 6443, 7001, 7002, 8000, 8001, 8008, 8009, 8010, 8020,
	8080, 8081, 8089, 8090, 8161, 8443, 8444, 8500, 8848, 9000, 9001, 9042,
	9090, 9091, 9092, 9200, 9300, 9418, 9999, 10000, 11211, 18080, 27017,
	28017, 50000, 50070, 61616,
}

// Collect 对目标的 IP 扫描端口，产出带端口的资产。
func (p *PortScanCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	// 该采集器以 resolve 产物为输入：引擎会把 resolve 结果合并进 Target.IPs。
	var assets []*model.Asset
	for _, ip := range tgt.IPs {
		open := ScanPorts(ctx, ip, opt.TopPorts, opt.PortTimeout, opt.PortConcurrency, opt.Progress)
		for _, port := range open {
			a := newBaseAsset(proj.ID, tgt.Root)
			if tgt.IsIP {
				a.Host = tgt.Root
			}
			a.IP = ip
			a.Port = port
			a.Service = ServiceName(port)
			a.Source = SrcPortScan
			assets = append(assets, a)
		}
		opt.Logf("[portscan] %s 开放 %d 个端口", ip, len(open))
	}
	return assets, nil
}

// ScanPorts 扫描单个 IP 的端口列表，返回开放端口。
func ScanPorts(ctx context.Context, ip string, ports []int, timeout time.Duration, concurrency int, progress func(msg string)) []int {
	if len(ports) == 0 {
		ports = TopPorts
	}
	if concurrency <= 0 {
		concurrency = 300
	}
	if timeout <= 0 {
		timeout = 1200 * time.Millisecond
	}
	var mu sync.Mutex
	var open []int
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for _, port := range ports {
		select {
		case <-ctx.Done():
			wg.Wait()
			return open
		default:
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			if dialPort(ctx, ip, port, timeout) {
				mu.Lock()
				open = append(open, port)
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	open = dedupPorts(open)
	if progress != nil {
		progress(fmt.Sprintf("portscan %s 完成，开放 %d", ip, len(open)))
	}
	return open
}

// dialPort 尝试 TCP connect。
func dialPort(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, strconv.Itoa(port)))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// dedupPorts 去重并升序排序。
func dedupPorts(ports []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, p := range ports {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

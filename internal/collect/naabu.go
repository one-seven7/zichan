package collect

import (
	"bufio"
	"context"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"zichan/internal/model"
)

// NaabuCollector naabu 端口扫描采集器。
// 优先调用外部 naabu（-json），未安装时降级为内置 TCP 扫描。
type NaabuCollector struct{}

// Name 实现 Collector。
func (n *NaabuCollector) Name() string { return SrcNaabu }

// naabuJSON naabu -json 输出结构。
type naabuJSON struct {
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Port    int    `json:"port"`
}

// Collect 实现 Collector。与内置 portscan 行为一致，仅实现不同。
func (n *NaabuCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if len(tgt.IPs) == 0 {
		return nil, nil
	}
	path, _ := opt.ToolPath(SetToolNaabu)
	if path == "" {
		path = LookPath("naabu")
	}
	if path == "" {
		// 降级：直接复用内置扫描器，结果与本采集器语义一致。
		ps := &PortScanCollector{}
		return ps.Collect(ctx, proj, tgt, opt)
	}
	var assets []*model.Asset
	for _, ip := range tgt.IPs {
		ports, err := n.scanOne(ctx, path, ip, opt)
		if err != nil {
			opt.Logf("[naabu] %s 扫描失败，降级内置扫描: %v", ip, err)
			ps := &PortScanCollector{}
			sub, _ := ps.Collect(ctx, proj, &Target{Raw: ip, Root: tgt.Root, IsIP: true, Host: ip, IPs: []string{ip}}, opt)
			assets = append(assets, sub...)
			continue
		}
		for _, port := range ports {
			a := newBaseAsset(proj.ID, tgt.Root)
			if tgt.IsIP {
				a.Host = tgt.Root
			}
			a.IP = ip
			a.Port = port
			a.Service = ServiceName(port)
			a.Source = SrcNaabu
			assets = append(assets, a)
		}
		opt.Logf("[naabu] %s 开放 %d 个端口", ip, len(ports))
	}
	return assets, nil
}

// scanOne 用 naabu 扫描单个 IP。
func (n *NaabuCollector) scanOne(ctx context.Context, path, ip string, opt Options) ([]int, error) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
	defer cancel()
	portArg := portListArg(opt.TopPorts)
	args := []string{"-host", ip, "-p", portArg, "-json", "-silent"}
	// 容器（Linux 无 root 时）默认 SYN 扫描会因权限失败，-sct 显式退回 TCP 连接扫描；
	// root / NET_RAW 环境下该参数同样有效，仅扫描方式不同，Windows 忽略此参数不报错。
	if runtime.GOOS != "windows" {
		args = append(args, "-sct")
	}
	cmd := exec.CommandContext(cctx, path, args...)
	// v6.6.1：WaitDelay 保证超时后子进程树握住管道时 Scanner/Wait 仍可收敛。
	cmd.WaitDelay = 10 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var ports []int
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var nj naabuJSON
		if jsonErr := jsonUnmarshal(line, &nj); jsonErr == nil && nj.Port > 0 {
			ports = append(ports, nj.Port)
			continue
		}
		// 兼容纯文本输出 "IP:PORT"
		if i := strings.LastIndex(line, ":"); i >= 0 {
			if p, e := strconv.Atoi(line[i+1:]); e == nil {
				ports = append(ports, p)
			}
		}
	}
	if err := cmd.Wait(); err != nil && cctx.Err() == nil {
		return ports, err
	}
	return dedupPorts(ports), nil
}

// portListArg 把端口列表折叠为 naabu 的 -p 参数（连续端口折叠为 a-b 区段）。
// v6.6.1 修复：全端口 65535 个逐个逗号拼接会生成 ~39 万字符的单个 argv，
// 超出 Linux E2BIG / Windows 32K 命令行上限导致外部工具必然启动失败；
// naabu -p 原生支持 a-b 区段语法，折叠后全端口仅 "1-65535"。
// 列表为空时回退内置默认端口表（口径与内置扫描一致）。
func portListArg(ports []int) string {
	if len(ports) == 0 {
		ports = TopPorts
	}
	return collapsePortRanges(ports)
}

// collapsePortRanges 排序去重后把连续端口折叠为 "a-b" 区段（逗号分隔）。
func collapsePortRanges(ports []int) string {
	if len(ports) == 0 {
		return "" // v6.16.0: empty input previously panicked on sorted[0]
	}
	sorted := append([]int(nil), ports...)
	sort.Ints(sorted)
	var parts []string
	start, prev := sorted[0], sorted[0]
	flush := func() {
		if start == prev {
			parts = append(parts, strconv.Itoa(start))
		} else {
			parts = append(parts, strconv.Itoa(start)+"-"+strconv.Itoa(prev))
		}
	}
	for _, p := range sorted[1:] {
		if p == prev+1 {
			prev = p
			continue
		}
		flush()
		start, prev = p, p
	}
	flush()
	return strings.Join(parts, ",")
}

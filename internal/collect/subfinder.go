package collect

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"zichan/internal/model"
)

// SubfinderCollector subfinder 子域名枚举采集器。
// 优先调用 PATH 中的 subfinder（-json 输出），未安装时降级为内置 passive 枚举。
type SubfinderCollector struct{}

// Name 实现 Collector。
func (s *SubfinderCollector) Name() string { return SrcSubfinder }

// subfinderJSON subfinder -json 输出结构。
type subfinderJSON struct {
	Host   string `json:"host"`
	Source string `json:"source"`
}

// Collect 实现 Collector。
func (s *SubfinderCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP {
		return nil, nil // subfinder 只针对域名
	}
	// 设置页指定的工具路径/命令优先，其次 PATH 检测，最后内置被动枚举。
	if path, _ := opt.ToolPath(SetToolSubfinder); path != "" {
		opt.Logf("[subfinder] 调用外部 subfinder: %s", tgt.Root)
		return s.runExternal(ctx, proj, path, tgt, opt)
	}
	if path := LookPath("subfinder"); path != "" {
		opt.Logf("[subfinder] 调用外部 subfinder: %s", tgt.Root)
		return s.runExternal(ctx, proj, path, tgt, opt)
	}
	opt.Logf("[subfinder] 未安装 subfinder，使用内置被动枚举: %s", tgt.Root)
	return s.runBuiltIn(ctx, proj, tgt, opt)
}

// runExternal 调用外部 subfinder。
func (s *SubfinderCollector) runExternal(ctx context.Context, proj *model.Project, path string, tgt *Target, opt Options) ([]*model.Asset, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, path, "-d", tgt.Root, "-json", "-silent", "-all")
	// v6.6.1：WaitDelay 保证超时后子进程树握住管道时 Scanner/Wait 仍可收敛。
	cmd.WaitDelay = 10 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("启动 subfinder 失败: %w", err)
	}
	var assets []*model.Asset
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var sj subfinderJSON
		if err := json.Unmarshal([]byte(line), &sj); err == nil && sj.Host != "" {
			assets = append(assets, domainAsset(proj.ID, tgt.Root, sj.Host, "subfinder"))
		}
	}
	waitErr := cmd.Wait()
	if cctx.Err() != nil {
		return assets, fmt.Errorf("subfinder 超时或被取消")
	}
	if waitErr != nil {
		// subfinder 非零退出但可能有部分结果，不视为致命错误
		opt.Logf("[subfinder] 退出码非零: %v", waitErr)
	}
	return assets, nil
}

// runBuiltIn 未安装 subfinder 时的内置兜底：
// 复用 crt.sh 证书透明度（与 crtsh 源共享进程内缓存，同轮扫描只请求一次）。
func (s *SubfinderCollector) runBuiltIn(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	names := crtshLookup(ctx, tgt.Root, "[subfinder]", opt)
	assets := make([]*model.Asset, 0, len(names))
	for _, name := range names {
		assets = append(assets, domainAsset(proj.ID, tgt.Root, name, SrcSubfinder))
	}
	return assets, nil
}

// domainAsset 构造一条纯域名资产（无 IP / 端口）。
func domainAsset(projID, root, host, source string) *model.Asset {
	a := newBaseAsset(projID, root)
	a.Host = host
	a.Source = source
	return a
}

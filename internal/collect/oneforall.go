package collect

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"zichan/internal/model"
)

// OneForAllCollector OneForAll 子域收集集成（外部 Python 工具）。
// PATH 中存在 oneforall 入口且 --help 校验通过时启用；否则提示跳过，不影响扫描。
// 结果 CSV 优先从输出目录查找，找不到时回退解析 stdout 中的 CSV 片段。
type OneForAllCollector struct{}

// Name 实现 Collector。
func (o *OneForAllCollector) Name() string { return SrcOneForAll }

// Collect 实现 Collector。仅处理域名目标（IP 目标无子域概念）。
func (o *OneForAllCollector) Collect(ctx context.Context, proj *model.Project, tgt *Target, opt Options) ([]*model.Asset, error) {
	if tgt.IsIP || tgt.Root == "" {
		return nil, nil
	}
	path, pathArgs := externalOneForAll(opt)
	if path == "" {
		opt.Logf("[oneforall] 未检测到可用的 OneForAll（可在设置页指定路径/命令，或 PATH 中提供 oneforall 入口），跳过")
		return nil, nil
	}
	opt.Logf("[oneforall] 调用外部 OneForAll: %s", tgt.Root)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()

	runDir, err := os.MkdirTemp("", "oneforall-run-")
	if err != nil {
		runDir = "."
	} else {
		defer func() { _ = os.RemoveAll(runDir) }()
	}

	host := tgt.Root
	// 设置页命令模板里的 {{target}} 占位符替换为目标；其余参数照原逻辑附加。
	buildArgs := func(extra ...string) []string {
		args := make([]string, 0, len(pathArgs)+len(extra)+3)
		for _, a := range pathArgs {
			args = append(args, strings.ReplaceAll(a, "{{target}}", host))
		}
		args = append(args, "--target", host, "--fmt", "csv")
		args = append(args, extra...)
		return args
	}
	run := func(extra ...string) ([]byte, error) {
		cmd := exec.CommandContext(cctx, path, buildArgs(extra...)...)
		cmd.Dir = runDir
		// v6.6.1：设置 WaitDelay——超时 Kill 只杀直接子进程，OneForAll（Python）会
		// spawn 大量子工具，孙进程握住 stdout 管道时 CombinedOutput 的 Wait 永不返回，
		// 整个扫描 goroutine 卡死、项目状态永远停在 running。WaitDelay 到期后强制
		// 关闭管道并返回，保证 ctx 超时可收敛。
		cmd.WaitDelay = 10 * time.Second
		return cmd.CombinedOutput()
	}
	// 优先关闭爆破/指纹等耗时段（多数版本支持），失败则用默认参数重跑。
	out, err := run("--brute", "False", "--enable", "False")
	if err != nil {
		out, err = run()
	}
	if err != nil {
		return nil, fmt.Errorf("OneForAll 执行失败: %v: %s", err, truncStr(string(out), 300))
	}

	csvData := findResultCSV([]string{runDir, filepath.Dir(path)}, host, out)
	assets := parseOneForAllCSV(bytes.NewReader(csvData))
	for _, a := range assets {
		a.ProjectID = proj.ID
		a.Root = tgt.Root
		a.Source = SrcOneForAll
	}
	if len(assets) == 0 && !bytes.Contains(csvData, []byte("subdomain")) {
		opt.Logf("[oneforall] %s 未找到结果 CSV（stdout 也不含 CSV 数据）", tgt.Root)
		return nil, nil
	}
	opt.Logf("[oneforall] %s 收集到 %d 个子域", tgt.Root, len(assets))
	return assets, nil
}

var (
	oneforallOnce   sync.Once
	oneforallUsable bool
)

// externalOneForAll 返回可用的 OneForAll 可执行入口路径与命令模板参数。
// 设置页显式指定路径/命令（如 "python D:\\OneForAll\\oneforall.py"）时直接信任配置；
// 否则回退 PATH 检测，并借助 --help 输出校验是 OneForAll 本体（避免同名工具误判）。
func externalOneForAll(opt Options) (string, []string) {
	if path, args := opt.ToolPath(SetToolOneForAll); path != "" {
		return path, args
	}
	path := LookPath("oneforall")
	if path == "" {
		path = LookPath("oneforall.py") // 常见安装形态：python 入口脚本
		if path == "" {
			return "", nil
		}
	}
	oneforallOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, "--help").CombinedOutput()
		oneforallUsable = err == nil && strings.Contains(strings.ToLower(string(out)), "target")
	})
	if oneforallUsable {
		return path, nil
	}
	return "", nil
}

// findResultCSV 在候选目录中查找 OneForAll 结果 CSV（限定深度 5 / 文件数 2000），
// 找不到且 stdout 形似 CSV（含表头）时回退 stdout。
func findResultCSV(roots []string, host string, stdout []byte) []byte {
	target := host + "_result_export.csv"
	for _, root := range roots {
		if root == "" {
			continue
		}
		var found []byte
		count := 0
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return nil // 忽略不可读目录
			}
			if d.IsDir() {
				return depthLimit(root, p)
			}
			count++
			if count > 2000 {
				return fs.SkipAll
			}
			// v6.6.1：必须命中当前目标的文件名——原先 Contains("result_export") 会
			// 命中历史扫描的其它域名 CSV（WalkDir 字典序更靠前），跨目标数据污染。
			if d.Name() == target || (host != "" && strings.Contains(d.Name(), host) && strings.Contains(d.Name(), "result_export")) {
				if data, rerr := os.ReadFile(p); rerr == nil && len(data) > 0 {
					found = data
					return fs.SkipAll
				}
			}
			return nil
		})
		if err == nil && len(found) > 0 {
			return found
		}
	}
	if bytes.Contains(stdout, []byte("subdomain")) { // stdout 兜底
		return stdout
	}
	return nil
}

// depthLimit 目录遍历深度限制（root 起算最多 5 层）。
func depthLimit(root, cur string) error {
	rel, err := filepath.Rel(root, cur)
	if err != nil {
		return nil
	}
	if strings.Count(rel, string(filepath.Separator)) >= 5 {
		return fs.SkipDir
	}
	return nil
}

// parseOneForAllCSV 解析 OneForAll 的 CSV 输出，按表头列名取值，兼容不同版本列布局。
func parseOneForAllCSV(r io.Reader) []*model.Asset {
	cr := csv.NewReader(bufioReader(r))
	cr.FieldsPerRecord = -1 // 列数可变
	rows, err := cr.ReadAll()
	if err != nil || len(rows) < 2 {
		return nil
	}
	head := rows[0]
	idx := func(name string) int {
		for i, h := range head {
			if strings.EqualFold(strings.TrimSpace(h), name) {
				return i
			}
		}
		return -1
	}
	iHost := idx("subdomain")
	if iHost < 0 {
		iHost = idx("host")
	}
	iIP, iPort := idx("ip"), idx("port")
	iTitle, iStatus := idx("title"), idx("statuscode")
	var assets []*model.Asset
	for _, row := range rows[1:] {
		get := func(i int) string {
			if i >= 0 && i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		h := strings.ToLower(get(iHost))
		if h == "" {
			continue
		}
		a := &model.Asset{Host: h, IP: get(iIP), Title: get(iTitle)}
		if p := atoi(get(iPort)); p > 0 && p <= 65535 {
			a.Port = p
		}
		if s := atoi(get(iStatus)); s > 0 {
			a.StatusCode = s
		}
		assets = append(assets, a)
	}
	return assets
}

// bufioReader io.Reader 包装（预留缓冲扩展点）。
func bufioReader(r io.Reader) io.Reader { return r }

// truncStr 截断字符串到 n 字符。
func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

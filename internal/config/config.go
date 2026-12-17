// Package config 负责加载与持久化 zichan 的运行配置。
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config 应用配置。
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Database DatabaseConfig `yaml:"database"`
	Scan     ScanConfig     `yaml:"scan"`
	Log      LogConfig      `yaml:"log"`
}

// ServerConfig HTTP 服务配置。
type ServerConfig struct {
	Host string `yaml:"host"` // 监听地址
	Port int    `yaml:"port"` // 监听端口
}

// DatabaseConfig 存储配置。
type DatabaseConfig struct {
	Path string `yaml:"path"` // SQLite 文件路径
}

// ScanConfig 扫描行为配置。
type ScanConfig struct {
	HTTPTimeoutSec    int `yaml:"http_timeout_sec"`     // HTTP 探测超时
	HTTPConcurrency   int `yaml:"http_concurrency"`     // HTTP 探测并发
	PortTimeoutMs     int `yaml:"port_timeout_ms"`      // 端口连接超时（毫秒）
	PortConcurrency   int `yaml:"port_concurrency"`     // 端口扫描并发
	DNSConcurrency    int `yaml:"dns_concurrency"`      // DNS 解析并发
	MaxTargetsPerProj int `yaml:"max_targets_per_proj"` // 单项目最大目标数
}

// LogConfig 日志配置。
// v6.6.1：移除 level / filename 两个死配置（全库无消费者，日志固定输出 stdout；
// 留着只会误导用户改了无效）。
type LogConfig struct {
	Dir string `yaml:"dir"` // 日志目录，空表示仅输出 stdout
}

// Default 返回默认配置。
func Default() *Config {
	return &Config{
		Server: ServerConfig{Host: "127.0.0.1", Port: 9447},
		Database: DatabaseConfig{Path: "data/zichan.db"},
		Scan: ScanConfig{
			HTTPTimeoutSec:    8,
			HTTPConcurrency:   20,
			PortTimeoutMs:     1200,
			PortConcurrency:   300,
			DNSConcurrency:    20,
			MaxTargetsPerProj: 50,
		},
		Log: LogConfig{Dir: "logs"},
	}
}

// Addr 返回监听地址。
func (c *Config) Addr() string { return fmt.Sprintf("%s:%d", c.Server.Host, c.Server.Port) }

// DatabaseDir 返回数据库文件所在目录（数据目录；相对路径时按工作目录解析）。
func (c *DatabaseConfig) Dir() string {
	d := filepath.Dir(c.Path)
	if d == "." || d == "" {
		return "."
	}
	return d
}

// Load 从 path 加载配置；文件不存在时创建默认配置文件。
func Load(path string) (*Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	explicitHost := false
	if err == nil {
		// v6.6.1：先探测 host 键是否显式出现在文件里。原实现无法区分「文件里没写
		// （取默认值）」与「用户显式写了 host: 127.0.0.1」——Linux 服务器上为安全
		// 考虑仅本机监听的显式配置会被静默改绑 0.0.0.0 暴露到所有网卡。
		var probe struct {
			Server struct {
				Host *string `yaml:"host"`
			} `yaml:"server"`
		}
		if yaml.Unmarshal(data, &probe) == nil && probe.Server.Host != nil {
			explicitHost = true
		}
		if err := yaml.Unmarshal(data, cfg); err != nil {
			return nil, fmt.Errorf("解析配置 %s 失败: %w", path, err)
		}
	} else if os.IsNotExist(err) {
		// 写出默认配置文件，方便用户后续修改。
		if out, e := yaml.Marshal(cfg); e == nil {
			_ = os.MkdirAll(filepath.Dir(path), 0o755)
			_ = os.WriteFile(path, out, 0o644)
		}
	} else {
		return nil, err
	}
	cfg.normalize()
	// 容器内默认监听 0.0.0.0（否则端口映射后宿主机无法访问）；ZICHAN_HOST /
	// 显式配置文件里的 host 键始终优先。v6.6.1：仅在文件未显式写 host 时应用容器默认。
	if !explicitHost && runtime.GOOS != "windows" && cfg.Server.Host == "127.0.0.1" && os.Getenv("ZICHAN_HOST") == "" {
		cfg.Server.Host = "0.0.0.0"
	}
	// 环境变量覆盖（便于容器化部署）。
	if v := os.Getenv("ZICHAN_HOST"); v != "" {
		cfg.Server.Host = v
	}
	if v := os.Getenv("ZICHAN_PORT"); v != "" {
		// strconv.Atoi 严格校验整串数字（Sscanf 会宽松接受 "8399abc" 这类尾巴）。
		if p, e := strconv.Atoi(strings.TrimSpace(v)); e == nil && p > 0 && p <= 65535 {
			cfg.Server.Port = p
		}
	}
	return cfg, nil
}

// normalize 修正非法值。
func (c *Config) normalize() {
	if c.Server.Port <= 0 || c.Server.Port > 65535 {
		c.Server.Port = 9447
	}
	if c.Server.Host == "" {
		c.Server.Host = "127.0.0.1"
	}
	if c.Database.Path == "" {
		c.Database.Path = "data/zichan.db"
	}
	s := &c.Scan
	if s.HTTPTimeoutSec <= 0 { s.HTTPTimeoutSec = 8 }
	if s.HTTPConcurrency <= 0 { s.HTTPConcurrency = 20 }
	if s.PortTimeoutMs <= 0 { s.PortTimeoutMs = 1200 }
	if s.PortConcurrency <= 0 { s.PortConcurrency = 300 }
	if s.DNSConcurrency <= 0 { s.DNSConcurrency = 20 }
	if s.MaxTargetsPerProj <= 0 { s.MaxTargetsPerProj = 50 }
}

// EnsureDirs 确保数据库与日志目录存在。
func (c *Config) EnsureDirs() error {
	if d := filepath.Dir(c.Database.Path); d != "." && d != "" {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
	}
	if c.Log.Dir != "" {
		if err := os.MkdirAll(c.Log.Dir, 0o755); err != nil {
			return err
		}
	}
	return nil
}

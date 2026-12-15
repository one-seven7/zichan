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
type LogConfig struct {
	Level  string `yaml:"level"`  // debug / info / warn / error
	Dir    string `yaml:"dir"`    // 日志目录，空表示仅输出 stdout
	Filename string `yaml:"filename"`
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
		Log: LogConfig{Level: "info", Dir: "logs", Filename: "zichan.log"},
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
	if err == nil {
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
	// 容器内默认监听 0.0.0.0（否则端口映射后宿主机无法访问）；
	// 显式配置/ZICHAN_HOST 时以配置与环境变量为准。
	if runtime.GOOS != "windows" && cfg.Server.Host == "127.0.0.1" && os.Getenv("ZICHAN_HOST") == "" {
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
	if c.Log.Level == "" { c.Log.Level = "info" }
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

package collect

import (
	"encoding/json"
	"time"
)

// init 注册全部采集器。
func init() {
	Register(&SubfinderCollector{})
	Register(&CrtshCollector{})
	Register(&CertspotterCollector{})
	Register(&ChinazCollector{})
	Register(&IntelXCollector{})
	Register(&URLScanCollector{})
	Register(&DNSBruteCollector{})
	Register(&ResolveCollector{})
	Register(&PortScanCollector{})
	Register(&NaabuCollector{})
	Register(&NmapCollector{})
	Register(&HTTPProbeCollector{})
	Register(&FOFACollector{})
	Register(&HunterCollector{})
	Register(&QuakeCollector{})
	Register(&ZoomEyeCollector{})
	Register(&CensysCollector{})
	Register(&ShodanCollector{})
	Register(&OneForAllCollector{})
}

// jsonUnmarshal 简化 json.Unmarshal 调用。
func jsonUnmarshal(data string, v any) error {
	return json.Unmarshal([]byte(data), v)
}

// DefaultOptions 按配置构造默认扫描选项。
func DefaultOptions(httpTimeout, portTimeout time.Duration, httpConc, portConc, dnsConc int) Options {
	return Options{
		HTTPTimeout:     httpTimeout,
		HTTPConcurrency: httpConc,
		PortTimeout:     portTimeout,
		PortConcurrency: portConc,
		DNSConcurrency:  dnsConc,
		TopPorts:        TopPorts,
	}
}

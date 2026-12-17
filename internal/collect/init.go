package collect

import (
	"encoding/json"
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
	Register(&SecurityTrailsCollector{})
	Register(&GitHubCollector{})
	Register(&VirusTotalCollector{})
}

// jsonUnmarshal 简化 json.Unmarshal 调用。
func jsonUnmarshal(data string, v any) error {
	return json.Unmarshal([]byte(data), v)
}

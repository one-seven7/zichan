package collect

import "testing"

// udpprobe_test.go —— UDP 扩展单测（v6.18.0 批次 B）。

func TestParseUdpPortSpec(t *testing.T) {
	cases := []struct { spec string; want []int }{
		{"", nil},
		{"53", []int{53}},
		{"53,123,161", []int{53, 123, 161}},
		{"53, 123 , 53", []int{53, 123}},
		{"53,abc,99999,0", []int{53}},
	}
	for _, c := range cases {
		got := ParseUdpPortSpec(c.spec)
		if len(got) != len(c.want) { t.Fatalf("spec %q: got %v want %v", c.spec, got, c.want) }
		for i := range got {
			if got[i] != c.want[i] { t.Fatalf("spec %q: got %v want %v", c.spec, got, c.want) }
		}
	}
}

func TestBuildUDPPlan(t *testing.T) {
	base := buildUDPPlan(Options{})
	if len(base) != 10 { t.Fatalf("default plan = %d, want 10", len(base)) }
	on := buildUDPPlan(Options{Tools: map[string]string{"udp_ssdp_probe": "1"}})
	if len(on) != 11 { t.Fatalf("ssdp-on plan = %d, want 11", len(on)) }
	p53 := buildUDPPlan(Options{Tools: map[string]string{"udp_ports": "53"}})
	if len(p53) != 1 || p53[0].port != 53 { t.Fatalf("filter 53 plan = %v", p53) }
	both := buildUDPPlan(Options{Tools: map[string]string{"udp_ports": "53,1900", "udp_ssdp_probe": "1"}})
	if len(both) != 2 { t.Fatalf("53+ssdp plan = %d, want 2", len(both)) }
	both2 := buildUDPPlan(Options{Tools: map[string]string{"udp_ports": "53,1900"}})
	if len(both2) != 1 || both2[0].port != 53 { t.Fatalf("53+1900 ssdp-off plan = %v", both2) }
}

func TestUDPServiceName(t *testing.T) {
	if udpServiceName(53) != "udp/dns" { t.Fatalf("53 -> %q", udpServiceName(53)) }
	if udpServiceName(123) != "udp/ntp" { t.Fatalf("123 -> %q", udpServiceName(123)) }
	if udpServiceName(161) != "udp/snmp" { t.Fatalf("161 -> %q", udpServiceName(161)) }
	if udpServiceName(1900) != "udp/ssdp" { t.Fatalf("1900 -> %q", udpServiceName(1900)) }
}

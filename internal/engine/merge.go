package engine

import (
	"strings"
	"time"

	"zichan/internal/model"
	"zichan/internal/collect"
)

// mergeAsset 合并同一资产的多次采集结果：指纹字段取非空优先。
func mergeAsset(dst, src *model.Asset) *model.Asset {
	if dst == nil {
		if src.FirstSeenAt.IsZero() {
			src.FirstSeenAt = time.Now()
		}
		return src
	}
	if dst.Root == "" {
		dst.Root = src.Root
	}
	if dst.Scheme == "" {
		dst.Scheme = src.Scheme
	}
	if dst.Title == "" {
		dst.Title = src.Title
	}
	if dst.Server == "" {
		dst.Server = src.Server
	}
	if dst.StatusCode == 0 {
		dst.StatusCode = src.StatusCode
	}
	if src.CDN {
		dst.CDN = true
	}
	if dst.Extra == "" {
		dst.Extra = src.Extra
	}
	if dst.Service == "" {
		dst.Service = src.Service
	}
	// v6.10.0 修复：增强字段同样取非空优先——端口扫描行先到时，httpx 行携带的
	// BodyHash/Tech/敏感信息/暴露面/证书/指纹/截图此前被整体丢弃（Tech/Leaks
	// 自 v6/v6.7 起一直在静默丢失，冒烟测试抓出）。
	if dst.BodyHash == "" {
		dst.BodyHash = src.BodyHash
	}
	if dst.Tech == "" {
		dst.Tech = src.Tech
	}
	if dst.Leaks == "" {
		dst.Leaks = src.Leaks
	}
	if dst.Exposure == "" {
		dst.Exposure = src.Exposure
	}
	if dst.TLSIssuer == "" {
		dst.TLSIssuer = src.TLSIssuer
	}
	if dst.TLSNotAfter == nil && src.TLSNotAfter != nil {
		dst.TLSNotAfter = src.TLSNotAfter
	}
	if dst.Fingerprint == "" {
		dst.Fingerprint = src.Fingerprint
	}
	if dst.Screenshot == "" {
		dst.Screenshot = src.Screenshot
	}
	if dst.Source == "" {
		dst.Source = src.Source
	} else if src.Source != "" && !strings.Contains(dst.Source, src.Source) {
		dst.Source += "," + src.Source
	}
	return dst
}

// guessRoot 为缺失归属的资产猜测目标根（按域名后缀 / IP 精确匹配）。
func guessRoot(a *model.Asset, targets []*collect.Target) string {
	host := strings.TrimSuffix(strings.ToLower(a.Host), ".")
	for _, t := range targets {
		if t.IsIP {
			if a.IP == t.Root || host == t.Root {
				return t.Root
			}
			continue
		}
		if host == t.Root || strings.HasSuffix(host, "."+t.Root) {
			return t.Root
		}
	}
	return ""
}

// SPDX-License-Identifier: MPL-2.0

package api

import (
	"os"
	"runtime"
	"strings"

	authservice "github.com/CRACKRAMMER/PrismRay/backend/internal/auth"
)

// FeatureCapability describes whether a runtime feature is supported on the current host/core build.
type FeatureCapability struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
}

// RuntimeCapabilities summarizes host and core feature availability so the UI can disable unsupported controls.
type RuntimeCapabilities struct {
	SystemProxy    FeatureCapability `json:"system_proxy"`
	TUN            FeatureCapability `json:"tun"`
	Tailscale      FeatureCapability `json:"tailscale"`
	RouterTProxy   FeatureCapability `json:"router_tproxy"`
	SingleCoreMode bool              `json:"single_core_mode"`
	OpenWrt        bool              `json:"openwrt"`
	SingBoxTags    []string          `json:"singbox_tags,omitempty"`
}

var isOpenWrtHostFn = defaultIsOpenWrtHost

func defaultIsOpenWrtHost() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if _, err := os.Stat("/etc/openwrt_release"); err == nil {
		return true
	}
	if _, err := os.Stat("/etc/openwrt_version"); err == nil {
		return true
	}
	return false
}

func (s *Server) runtimeCapabilities() RuntimeCapabilities {
	openwrt := isOpenWrtHostFn()
	singleCore := s.isSingleCoreWebMode()

	// 1. System Proxy capability
	var sysProxyCap FeatureCapability
	if s.mode == authservice.ModeAndroid || runtime.GOOS == "android" {
		sysProxyCap = FeatureCapability{
			Supported: false,
			Reason:    "Android 端使用 VpnService 全局代理，不支持桌面系统代理",
		}
	} else {
		sup := s.proxyManager().CheckSupport()
		sysProxyCap = FeatureCapability{
			Supported: sup.Supported,
			Reason:    sup.Reason,
		}
	}

	// 2. sing-box core build tags inspection
	sbPath := strings.TrimSpace(s.SingBoxBinary())
	var sbMeta coreMetaInfo
	sbAvail := executableFile(sbPath)
	if sbAvail {
		sbMeta = detectCoreMeta(sbPath)
	}

	// 3. TUN capability
	tunCap := FeatureCapability{Supported: true}
	if s.mode != authservice.ModeAndroid && runtime.GOOS != "android" {
		if openwrt && sbAvail && sbMeta.TagsKnown && !sbMeta.HasGvisor {
			tunCap = FeatureCapability{
				Supported: false,
				Reason:    "当前 OpenWrt 路由器运行超轻量无 gVisor 核心，不支持桌面 TUN；请使用局域网 Mixed 代理或阶段二 TPROXY 透明代理",
			}
		} else if openwrt {
			tunCap = FeatureCapability{
				Supported: false,
				Reason:    "OpenWrt 路由器环境请使用局域网 Mixed 代理或 TPROXY 透明代理，不建议开启桌面 TUN",
			}
		} else if s.mode == authservice.ModeWeb && sbAvail && sbMeta.TagsKnown && !sbMeta.HasGvisor {
			tunCap = FeatureCapability{
				Supported: false,
				Reason:    "当前 sing-box 核心未编入 gVisor 协议栈，无法开启 mixed/gVisor TUN 模式",
			}
		}
	}

	// 4. Tailscale capability
	tsCap := FeatureCapability{Supported: true}
	if sbAvail && sbMeta.TagsKnown && !sbMeta.HasTailscale {
		tsCap = FeatureCapability{
			Supported: false,
			Reason:    "当前 sing-box 核心为轻量版，未编入 Tailscale (with_tailscale) 模块",
		}
	}

	return RuntimeCapabilities{
		SystemProxy:    sysProxyCap,
		TUN:            tunCap,
		Tailscale:      tsCap,
		RouterTProxy:   s.routerTProxyCapability(),
		SingleCoreMode: singleCore,
		OpenWrt:        openwrt,
		SingBoxTags:    sbMeta.Tags,
	}
}

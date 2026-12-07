// SPDX-License-Identifier: MPL-2.0

//go:build !linux

package api

import (
	"context"
	"net/http"
)

func (s *Server) isLinuxDesktopTProxyMode() bool { return false }

func (s *Server) loadDesktopTProxyConfig() RouterTProxyConfig { return defaultRouterTProxyConfig() }

func (s *Server) queryDesktopTProxyStatus(_ context.Context) RouterTProxyStatus {
	return RouterTProxyStatus{Supported: false}
}

func (s *Server) stopDesktopTProxyIfActive(_ context.Context) {}

func (s *Server) syncDesktopTProxyAfterStart(_ context.Context) {}

func (s *Server) hydrateDesktopTransparentConfig() {}

func (s *Server) applyDesktopTransparentConfig(_ context.Context, next RouterTProxyConfig) (RouterTProxyConfig, RouterTProxyStatus, error) {
	return next, RouterTProxyStatus{Supported: false}, &httpError{
		Code: http.StatusBadRequest,
		Msg:  "桌面端 TPROXY 仅在 Linux 系统支持",
	}
}

//go:build linux

// SPDX-License-Identifier: MPL-2.0

package tun

import (
	"context"
	"path/filepath"
	"testing"
)

func TestLinuxPrivilegeValidation(t *testing.T) {
	if err := AuthorizeWithPkexec(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty sing-box binary path")
	}
	if err := AuthorizeWithPkexec(context.Background(), filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected error for missing sing-box binary path")
	}
	if outputHasEffectiveCap("/usr/bin/sing-box cap_net_bind_service,cap_net_admin=ep", "cap_net_raw") {
		t.Fatal("expected cap_net_raw to report false when absent")
	}
	if !outputHasEffectiveCap("/usr/bin/sing-box cap_net_bind_service,cap_net_admin,cap_net_raw=ep", "cap_net_raw") {
		t.Fatal("expected cap_net_raw to report true when present in =ep set")
	}
}

//go:build unix

// SPDX-License-Identifier: MPL-2.0

package main

import (
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
)

func sudoInvokerIDs() (int, int, bool) {
	if os.Geteuid() != 0 {
		return -1, -1, false
	}
	uidStr := strings.TrimSpace(os.Getenv("SUDO_UID"))
	gidStr := strings.TrimSpace(os.Getenv("SUDO_GID"))
	if uidStr == "" {
		return -1, -1, false
	}
	uid, uErr := strconv.Atoi(uidStr)
	if uErr != nil || uid <= 0 {
		return -1, -1, false
	}
	gid := uid
	if gidStr != "" {
		if parsedGid, gErr := strconv.Atoi(gidStr); gErr == nil && parsedGid > 0 {
			gid = parsedGid
		}
	}
	return uid, gid, true
}

func statusSnapshotFileMode() os.FileMode {
	return 0o600
}

func chownFileFD(f *os.File) {
	if f == nil {
		return
	}
	uid, gid, ok := sudoInvokerIDs()
	if !ok {
		return
	}
	_ = f.Chown(uid, gid)
}

func chownPathToSudoInvoker(p string) {
	uid, gid, ok := sudoInvokerIDs()
	if !ok || strings.TrimSpace(p) == "" {
		return
	}
	clean := filepath.Clean(strings.TrimSpace(p))
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == "/" {
		return
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer r.Close()
	info, err := r.Lstat(base)
	if err != nil || info.Mode()&os.ModeSymlink != 0 {
		return
	}
	_ = r.Lchown(base, uid, gid)
}

func chownRootTree(r *os.Root, relDir string, uid, gid int, depth int) {
	if depth > 16 {
		return
	}
	info, err := r.Lstat(relDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return
	}
	_ = r.Lchown(relDir, uid, gid)

	dirFile, err := r.Open(relDir)
	if err != nil {
		return
	}
	entries, readErr := dirFile.ReadDir(-1)
	_ = dirFile.Close()
	if readErr != nil {
		return
	}
	for _, entry := range entries {
		mode := entry.Type()
		if mode&os.ModeSymlink != 0 {
			continue
		}
		childRel := entry.Name()
		if relDir != "." {
			childRel = path.Join(relDir, entry.Name())
		}
		if entry.IsDir() {
			chownRootTree(r, childRel, uid, gid, depth+1)
			continue
		}
		// Never open child entries (a user-created FIFO would block forever);
		// os.Root.Lchown operates directly on the directory entry without following symlinks.
		if !mode.IsRegular() {
			continue
		}
		_ = r.Lchown(childRel, uid, gid)
	}
}

func chownTreeToSudoInvoker(root string) {
	uid, gid, ok := sudoInvokerIDs()
	if !ok || strings.TrimSpace(root) == "" {
		return
	}
	rootInfo, err := os.Lstat(root)
	if err != nil || rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return
	}
	r, err := os.OpenRoot(root)
	if err != nil {
		return
	}
	defer r.Close()
	chownRootTree(r, ".", uid, gid, 0)
}

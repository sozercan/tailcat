// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !ts_omit_ssh

package main

import "github.com/pkg/sftp"

func init() {
	// Clients ask for a directory listing one reply at a time, so the
	// default of 100 entries per reply makes large directories slow to list
	// over a long round trip. The tailcat package limits replies by size,
	// to fewer entries than this.
	//
	// This is set here, not in the tailcat package, because it is global to
	// the process, and programs embedding tailcat may use pkg/sftp too.
	sftp.MaxFilelist = 500
}

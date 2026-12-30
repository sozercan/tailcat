// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

// The file service rides the SSH server, which only exists on these
// platforms, and the client side runs the system sftp.

//go:build (linux || darwin || windows) && !ts_omit_ssh

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/tailscale/tailcat"
	gossh "golang.org/x/crypto/ssh"
	"tailscale.com/types/logger"
)

// runSFTPBatch runs the system sftp against addr with the given batch
// commands, returning its combined output and error.
func runSFTPBatch(t *testing.T, e *testEnv, addr, batch string) ([]byte, error) {
	t.Helper()
	proxyCommand, err := sshProxyCommand(e.bin, "new", e.derpMapURL, addr, "22")
	if err != nil {
		t.Fatal(err)
	}
	batchFile := filepath.Join(t.TempDir(), "batch")
	if err := os.WriteFile(batchFile, []byte(batch), 0600); err != nil {
		t.Fatal(err)
	}
	// The timeout is a context rather than a watchdog goroutine calling
	// cmd.Process.Kill: Start can itself block for a long time in fork
	// on a loaded CI machine, and cmd.Process is nil until it returns.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sftp",
		"-o", "StrictHostKeyChecking no",
		"-o", "UserKnownHostsFile /dev/null",
		"-o", "LogLevel ERROR",
		"-o", "ProxyCommand="+proxyCommand,
		"-b", batchFile,
		sshDestHost(addr))
	cmd.Env = e.env
	return cmd.CombinedOutput()
}

// TestLS lists a read-only file server with the native ls
// subcommand, which needs no OpenSSH binaries.
func TestLS(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)

	serveDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(serveDir, "hello.txt"), []byte("hi"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(serveDir, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(serveDir, "sub", "inner.txt"), []byte("inner"), 0644); err != nil {
		t.Fatal(err)
	}

	_, addr, _ := e.startServer("serve", "--files="+serveDir)

	out, err := e.cmd("--key=new", "--derpmap-url="+e.derpMapURL, "ls", addr).CombinedOutput()
	if err != nil {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	if got, want := string(out), "hello.txt\nsub/\n"; got != want {
		t.Errorf("ls output = %q; want %q", got, want)
	}

	out, err = e.cmd("--key=new", "--derpmap-url="+e.derpMapURL, "ls", "-l", addr+":sub").CombinedOutput()
	if err != nil {
		t.Fatalf("ls -l: %v\n%s", err, out)
	}
	s := string(out)
	if !strings.Contains(s, "inner.txt") || !strings.Contains(s, "-rw-") {
		t.Errorf("ls -l output = %q; want a long listing of inner.txt", s)
	}
}

// TestServeFiles runs a read-only file server for a directory and
// checks that the stock OpenSSH sftp client can fetch a file from it
// but not write one to it.
func TestServeFiles(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("sftp"); err != nil {
		t.Skipf("no sftp client in $PATH: %v", err)
	}
	e := newTestEnv(t)

	serveDir := t.TempDir()
	const content = "file service e2e content"
	if err := os.WriteFile(filepath.Join(serveDir, "hello.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	_, addr, _ := e.startServer("serve", "--files="+serveDir+":ro")

	fetchDir := t.TempDir()
	got := filepath.Join(fetchDir, "got.txt")
	out, err := runSFTPBatch(t, e, addr, "get /hello.txt "+got+"\n")
	if err != nil {
		t.Fatalf("sftp get: %v\n%s", err, out)
	}
	v, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if string(v) != content {
		t.Errorf("fetched content = %q; want %q", v, content)
	}

	out, err = runSFTPBatch(t, e, addr, "put "+got+" /put-should-fail.txt\n")
	if err == nil {
		t.Errorf("sftp put to a read-only file server succeeded:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(serveDir, "put-should-fail.txt")); err == nil {
		t.Error("put-should-fail.txt exists in the served directory")
	}
}

// TestListLargeDirectory checks that the server sends a large directory in
// few replies. Clients ask for one reply at a time, so each costs them a
// network round trip.
func TestListLargeDirectory(t *testing.T) {
	t.Parallel()
	e := newTestEnv(t)

	const files = 1000
	serveDir := t.TempDir()
	for i := range files {
		if err := os.WriteFile(filepath.Join(serveDir, fmt.Sprintf("file%04d", i)), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	_, addr, _ := e.startServer("serve", "--files="+serveDir)

	cl := &tailcat.Client{
		Server:     tailcat.Addr(addr),
		DERPMapURL: e.derpMapURL,
		Logf:       logger.Discard,
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	conn, err := cl.DialTCPPort(ctx, 22)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sshConn, chans, reqs, err := gossh.NewClientConn(conn, "server", &gossh.ClientConfig{
		HostKeyCallback: gossh.InsecureIgnoreHostKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	sc := gossh.NewClient(sshConn, chans, reqs)
	defer sc.Close()
	sess, err := sc.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatal(err)
	}
	var replies bytes.Buffer
	sf, err := sftp.NewClientPipe(io.TeeReader(stdout, &replies), stdin)
	if err != nil {
		t.Fatal(err)
	}
	fis, err := sf.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(fis) != files {
		t.Errorf("listed %d files, want %d", len(fis), files)
	}
	sf.Close()
	sf.Wait()

	const fxpName = 104 // SSH_FXP_NAME
	names := 0
	for b := replies.Bytes(); len(b) > 0; b = b[4+binary.BigEndian.Uint32(b):] {
		if b[4] == fxpName {
			names++
		}
	}
	// At pkg/sftp's default of 100 files per reply, it takes 10.
	if names > 4 {
		t.Errorf("server sent %d files in %d replies, want at most 4", files, names)
	}
}

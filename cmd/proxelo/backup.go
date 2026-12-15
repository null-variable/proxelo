package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/null-variable/proxelo/internal/backup"
	"github.com/null-variable/proxelo/internal/breakglass"
)

// backupCmd writes a backup of the data directory's control state to a
// file, or to stdout for "-".
func backupCmd(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("PROXELO_DATA", "/var/lib/proxelo"), "data directory (env PROXELO_DATA)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: proxelo backup [-data dir] <file|->")
	}
	dir := filepath.Join(*dataDir, "control")
	ctx := context.Background()
	out := fs.Arg(0)
	if out == "-" {
		return backup.Write(ctx, dir, os.Stdout)
	}
	tmp := out + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = backup.Write(ctx, dir, f)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, out); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "backed up %s to %s\n", dir, out)
	return nil
}

// restoreCmd replaces the control state with a backup from a file, or
// stdin for "-". The control plane must be stopped.
func restoreCmd(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dataDir := fs.String("data", envOr("PROXELO_DATA", "/var/lib/proxelo"), "data directory (env PROXELO_DATA)")
	socket := fs.String("socket", envOr("PROXELO_BREAK_GLASS_SOCKET", ""), "break-glass socket, to see whether the control plane runs (default <data>/run/admin.sock)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: proxelo restore [-data dir] <file|->")
	}
	if *socket == "" {
		*socket = filepath.Join(*dataDir, "run", "admin.sock")
	}
	if breakglass.Running(*socket) {
		return fmt.Errorf("the control plane is running (its socket %s answers); stop it first", *socket)
	}
	var in io.Reader = os.Stdin
	if p := fs.Arg(0); p != "-" {
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		in = f
	}
	dir := filepath.Join(*dataDir, "control")
	aside, err := backup.Restore(context.Background(), dir, in, time.Now())
	if err != nil {
		return err
	}
	if aside != "" {
		fmt.Fprintf(os.Stderr, "the previous database is kept as %s\n", aside)
	}
	fmt.Fprintf(os.Stderr, "restored %s; start the control plane, which publishes the restored latest revision\n", dir)
	return nil
}

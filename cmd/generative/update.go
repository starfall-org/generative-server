package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/starfall-org/generative-server/internal/selfupdate"
)

func runUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	check := fs.Bool("check", false, "check the latest release without installing it")
	tag := fs.String("tag", "", "install a specific published release tag")
	force := fs.Bool("force", false, "reinstall even if the selected version is already installed")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 || (*check && *force) {
		return errors.New("use update [--check | --force] [--tag vX.Y.Z]")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	result, err := selfupdate.Run(ctx, selfupdate.Options{Current: version, Tag: *tag, Executable: exe, GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, Check: *check, Force: *force})
	if err != nil {
		return err
	}
	switch {
	case result.Updated:
		fmt.Printf("Updated generative: %s -> %s\nExecutable: %s\n", version, result.Tag, result.Executable)
		fmt.Println("Running daemons are unchanged. For a managed daemon, run: generative service restart")
	case result.UpToDate:
		fmt.Printf("Generative %s is already installed.\n", result.Tag)
	default:
		fmt.Printf("Installed: %s\nAvailable: %s\nRun: generative update\n", version, result.Tag)
	}
	return nil
}

// Command depdelta shows what a dependency change brings in.
package main

import (
	"context"
	"os"
	"os/signal"

	"github.com/abdulbaset-ks/depdelta/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	dir, err := os.Getwd()
	if err != nil {
		os.Stderr.WriteString("depdelta: " + err.Error() + "\n")
		os.Exit(cli.ExitError)
	}
	isTerminal := false
	if fi, err := os.Stdout.Stat(); err == nil {
		isTerminal = fi.Mode()&os.ModeCharDevice != 0
	}
	code := cli.Run(ctx, os.Args[1:], cli.Env{
		Stdout:     os.Stdout,
		Stderr:     os.Stderr,
		Dir:        dir,
		Getenv:     os.Getenv,
		IsTerminal: isTerminal,
	})
	stop()
	os.Exit(code)
}

// Command endeye is a CLI for authorized web security reconnaissance.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Vishalmani-11/EndEye/internal/cli"
)

// version can be replaced at build time with:
//
//	go build -ldflags "-X main.version=0.1.0" ./cmd/endeye
var version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr, version))
}

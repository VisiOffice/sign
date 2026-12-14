// Command visisign runs the VisiSign server.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/VisiOffice/sign/internal/server"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "visisign:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: visisign serve|version")
	}
	switch args[0] {
	case "version":
		fmt.Println(server.Version)
		return nil
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		addr := fs.String("addr", ":8080", "listen address")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		srv := &http.Server{
			Addr:              *addr,
			Handler:           server.New(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		slog.Info("listening", "addr", *addr, "version", server.Version)
		return srv.ListenAndServe()
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

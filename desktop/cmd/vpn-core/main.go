package main

import (
	"os"

	"github.com/relux-works/wave-tun/desktop/internal/core/vpncorecli"
)

func main() {
	app := vpncorecli.New(os.Stdout, os.Stderr)
	os.Exit(app.Run(os.Args[1:]))
}

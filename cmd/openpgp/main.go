package main

import (
	"os"

	"github.com/smartcard-go/openpgp/cmd/openpgp/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}

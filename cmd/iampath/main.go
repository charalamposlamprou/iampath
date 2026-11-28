package main

import (
	"os"

	"github.com/iampath/iampath/cmd/iampath/cli"
)

func main() {
	if err := cli.NewRootCmd().Execute(); err != nil {
		os.Exit(1)
	}
}

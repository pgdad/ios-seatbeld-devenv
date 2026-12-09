package main

import (
	"os"

	"github.com/pgdad/ios-seatbeld-devenv/internal/seatfence"
)

func main() { os.Exit(seatfence.Main(os.Args[1:], os.Stdout, os.Stderr)) }

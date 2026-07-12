package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: %s <command> [args...]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Available commands:\n")
		fmt.Fprintf(os.Stderr, "  send    Send a DNS packet and print the response\n")
		os.Exit(1)
	}

	subCmd := os.Args[1]
	args := os.Args[2:]

	switch subCmd {
	case "send":
		if err := runSendCmd(args); err != nil {
			os.Exit(1)
		}
	case "run":
		if err := runRunCmd(args); err != nil {
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", subCmd)
		os.Exit(1)
	}
}

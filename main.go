package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/fecailabs/bounce/internal/banner"
	"github.com/fecailabs/bounce/internal/cli"
	"github.com/fecailabs/bounce/internal/httpx"
	"github.com/fecailabs/bounce/internal/output"
	"github.com/fecailabs/bounce/internal/payload"
	"github.com/fecailabs/bounce/internal/scan"
)

const version = "0.3.0"

func main() {
	config, err := cli.Parse(os.Args[1:])
	if err != nil {
		os.Exit(2)
	}
	if config.Version {
		fmt.Println(version)
		return
	}

	color := !config.NoColor && isTerminal(os.Stderr)
	if !config.Quiet {
		fmt.Fprint(os.Stderr, banner.Render(version, color))
	}

	if len(config.URLs) == 0 {
		fmt.Fprintln(os.Stderr, "no targets supplied")
		os.Exit(1)
	}

	canary := config.Canary
	if canary == "" {
		canary = payload.Canary()
	}

	client := httpx.New(httpx.Options{
		Timeout:  time.Duration(config.Timeout) * time.Second,
		Insecure: config.Insecure,
		Proxy:    config.Proxy,
		Agent:    config.Agent,
		Headers:  config.Headers,
		Cookie:   config.Cookie,
	})

	findings := scan.Run(client, config.URLs, scan.Options{
		Method:      config.Method,
		Body:        config.Data,
		Only:        parseOnly(config.Params),
		Canary:      canary,
		FuzzNames:   config.FuzzNames,
		Follow:      config.Follow,
		Concurrency: config.Concurrency,
		Delay:       time.Duration(config.Delay) * time.Millisecond,
	})

	sink := os.Stdout
	if config.Output != "" {
		file, createErr := os.Create(config.Output)
		if createErr != nil {
			fmt.Fprintln(os.Stderr, "output file:", createErr)
			os.Exit(1)
		}
		defer file.Close()
		sink = file
	}

	writer := output.New(sink, color && config.Output == "", config.JSON)
	if reportErr := writer.Report(findings); reportErr != nil {
		fmt.Fprintln(os.Stderr, "write:", reportErr)
		os.Exit(1)
	}
	if !config.JSON && !config.Quiet {
		output.New(os.Stderr, color, false).Summary(len(findings), len(config.URLs))
	}
}

func parseOnly(raw string) map[string]bool {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	only := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			only[trimmed] = true
		}
	}
	return only
}

func isTerminal(file *os.File) bool {
	info, err := file.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

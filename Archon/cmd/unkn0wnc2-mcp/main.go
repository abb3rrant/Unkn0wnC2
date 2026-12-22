// unkn0wnc2-mcp is the stdio MCP (Model Context Protocol) server for the
// Archon controller. It speaks JSON-RPC over stdin/stdout and calls the Archon
// REST API with a scoped API token (minted in Archon under Settings -> MCP).
//
// Archon also serves the same tools over Streamable HTTP at POST /mcp when the
// endpoint is enabled; this binary is the local, no-network-listener option.
//
// Environment:
//
//	ARCHON_URL                   Base URL of Archon, e.g. https://archon.example:8443
//	ARCHON_TOKEN                 Scoped API token (starts with eyJ...)
//	ARCHON_CA_CERT               Path to a PEM CA certificate for a self-signed Archon (optional)
//	ARCHON_INSECURE_SKIP_VERIFY  Set to 1 to disable TLS verification (local development only)
//	ARCHON_TIMEOUT_SECS          Per-request timeout in seconds (default 30)
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"unkn0wnc2/master/mcp"
)

var (
	version   = "dev"
	buildDate = "unknown"
)

func main() {
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Printf("unkn0wnc2-mcp %s (%s)\n", version, buildDate)
		return
	}

	logger := log.New(os.Stderr, "unkn0wnc2-mcp: ", log.LstdFlags)

	timeout := 30 * time.Second
	if v := os.Getenv("ARCHON_TIMEOUT_SECS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}
	insecure := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARCHON_INSECURE_SKIP_VERIFY"))) {
	case "1", "true", "yes":
		insecure = true
	}

	caller, err := mcp.NewHTTPCaller(os.Getenv("ARCHON_URL"), os.Getenv("ARCHON_TOKEN"), os.Getenv("ARCHON_CA_CERT"), insecure, timeout)
	if err != nil {
		logger.Fatalf("configuration error: %v", err)
	}
	if insecure {
		logger.Print("warning: TLS certificate verification is disabled (ARCHON_INSECURE_SKIP_VERIFY); prefer ARCHON_CA_CERT")
	}

	identity, err := mcp.LoadIdentity(caller)
	if err != nil {
		logger.Fatalf("%v", err)
	}
	logger.Printf("connected to %s as %s (token %q, engagement %q, egress %s, caps %v)", os.Getenv("ARCHON_URL"), identity.Operator, identity.TokenName, identity.EngagementID, identity.Egress, identity.Caps)

	server := mcp.NewServer(caller, version, identity, logger)
	if err := server.Serve(os.Stdin, os.Stdout); err != nil {
		logger.Fatalf("server error: %v", err)
	}
}

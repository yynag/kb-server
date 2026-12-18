// Package buildinfo carries the kb binary version reported by /healthz and MCP initialize.
package buildinfo

// Version is the service version; override it at link time with
// -ldflags "-X kb/internal/buildinfo.Version=<version>".
var Version = "0.1.0"

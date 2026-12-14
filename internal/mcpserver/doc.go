// Package mcpserver exposes VisiSign's service APIs as MCP tools over Streamable
// HTTP. Mount Server.Handler at /mcp behind apikey.RequireAPIKey. Every operation
// uses the API-key actor supplied by that middleware.
package mcpserver

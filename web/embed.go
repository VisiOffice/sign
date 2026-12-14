// Package web exposes the built frontend assets from web/dist for embedding by internal/web.
package web

import "embed"

// Dist holds the built web app files in web/dist.
// A .gitkeep file is kept in web/dist so Go builds succeed before the web app is built.
//
//go:embed all:dist
var Dist embed.FS

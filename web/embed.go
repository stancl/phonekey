// Package web holds the approval web app that phonekeyd serves.
package web

import "embed"

//go:embed index.html app.js sshsig.js keys.js ed25519.js p384.js mldsa.js all:vendor sw.js style.css manifest.webmanifest icon.svg icon-192.png icon-512.png
var FS embed.FS

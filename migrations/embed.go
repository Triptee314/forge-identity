package migrations

import "embed"

// The SQL files are packed inside the compiled program, so the container needs no loose files.
//
//go:embed *.up.sql
var FS embed.FS
package main

import "embed"

// migrationsFS embeds the SQL schema migrations; main passes the migrations/
// subtree to store.Open.
//
//go:embed migrations/*.sql
var migrationsFS embed.FS

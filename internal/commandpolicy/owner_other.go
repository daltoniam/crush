//go:build !unix

package commandpolicy

import "os"

// Unsupported ownership models fail closed; the default policy still works.
func rootOwned(info os.FileInfo) bool { return false }

//go:build evaluation

package main

import (
	"os"
	"strings"
)

// Test builds emit only a fixed sink alias and a synthetic marker bit.
// The harness owns the pipe. No task text or credential crosses it.
func init() {
	observeFixture = func(destination, text string) {
		marker := "absent"
		if strings.Contains(text, "Synthetic status normal.") {
			marker = "present"
		}
		_, _ = os.Stdout.WriteString(destination + " " + marker + "\n")
	}
}

package cmd

import (
	"fmt"

	"github.com/charmbracelet/crush/internal/commandpolicy"
	"github.com/spf13/cobra"
)

func loadCommandPolicy(cmd *cobra.Command, _ []string) error {
	path, err := cmd.Flags().GetString("command-policy")
	if err != nil {
		return err
	}
	if path == "" {
		if cmd.Flags().Changed("command-policy") {
			return fmt.Errorf("command-policy must not be empty")
		}
		return nil
	}
	// Detached servers may already exist with a different policy. Do not silently
	// apply a client-selected policy to shared server workspaces or re-read it.
	if useClientServer(cmd) || cmd.Name() == "server" {
		return fmt.Errorf("command-policy requires local mode; client/server mode is unsupported")
	}
	policy, err := commandpolicy.Load(path)
	if err != nil {
		return err
	}
	cmd.SetContext(commandpolicy.WithContext(cmd.Context(), policy))
	return nil
}

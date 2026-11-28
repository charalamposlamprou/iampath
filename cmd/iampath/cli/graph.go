package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iampath/iampath/internal/graph"
	"github.com/iampath/iampath/internal/output"
)

func newGraphCmd(root *rootOptions) *cobra.Command {
	graphCmd := &cobra.Command{
		Use:   "graph",
		Short: "Inspect and export the IAMPath attack graph",
	}

	var fixturePath string
	var format string
	var outFile string

	exportCmd := &cobra.Command{
		Use:   "export",
		Short: "Export the constructed attack graph in JSON or Cytoscape format",
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := runSnapshotPipeline(cmd.Context(), fixturePath, root.cfg.Namespaces, "")
			if err != nil {
				return err
			}

			var payload any
			switch strings.ToLower(strings.TrimSpace(format)) {
			case "json", "":
				payload = res.Graph
			case "cytoscape":
				payload = graph.ToCytoscape(res.Graph)
			default:
				return fmt.Errorf("unsupported graph export format %q (expected json or cytoscape)", format)
			}

			writer := cmd.OutOrStdout()
			if outFile != "" {
				f, err := os.OpenFile(outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if err != nil {
					return fmt.Errorf("open output file %q: %w", outFile, err)
				}
				defer func() { _ = f.Close() }()
				writer = f
			}

			return output.RenderJSON(writer, payload)
		},
	}

	exportCmd.Flags().StringVar(&fixturePath, "fixture", "", "Path to synthetic EnvironmentSnapshot JSON fixture")
	exportCmd.Flags().StringVar(&format, "format", "json", "Graph export format (json|cytoscape)")
	exportCmd.Flags().StringVar(&outFile, "out", "", "Write exported graph to file instead of stdout")

	graphCmd.AddCommand(exportCmd)
	return graphCmd
}

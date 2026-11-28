package cli

import (
	"github.com/spf13/cobra"

	"github.com/iampath/iampath/internal/output"
)

func newFindingsCmd(root *rootOptions) *cobra.Command {
	findingsCmd := &cobra.Command{
		Use:   "findings",
		Short: "List and filter security findings",
	}

	var fixturePath string

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List findings from an analyzed snapshot",
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := runSnapshotPipeline(cmd.Context(), fixturePath, root.cfg.Namespaces, root.cfg.Severity)
			if err != nil {
				return err
			}
			return output.RenderReport(cmd.OutOrStdout(), res.Report, root.cfg.Output)
		},
	}
	listCmd.Flags().StringVar(&fixturePath, "fixture", "", "Path to synthetic EnvironmentSnapshot JSON fixture")

	findingsCmd.AddCommand(listCmd)
	return findingsCmd
}

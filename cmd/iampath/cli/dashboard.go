package cli

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"github.com/iampath/iampath/internal/graph"
)

//go:embed dashboard/*
var dashboardFiles embed.FS

func newDashboardCmd(root *rootOptions) *cobra.Command {
	var fixturePath, address string
	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Serve an interactive local attack-path dashboard",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(fixturePath) == "" {
				return fmt.Errorf("--fixture is required; run 'scan all --save-snapshot <path>' to create a reusable snapshot")
			}
			result, err := runSnapshotPipeline(cmd.Context(), fixturePath, root.cfg.Namespaces, root.cfg.Severity)
			if err != nil {
				return err
			}
			static, err := fs.Sub(dashboardFiles, "dashboard")
			if err != nil {
				return fmt.Errorf("load dashboard assets: %w", err)
			}
			mux := http.NewServeMux()
			mux.Handle("/", http.FileServer(http.FS(static)))
			mux.HandleFunc("/api/report", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := encodeJSON(w, result.Report); err != nil {
					root.logger.Error("write dashboard report", "error", err)
				}
			})
			mux.HandleFunc("/api/graph", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if err := encodeJSON(w, graph.ToCytoscape(result.Graph)); err != nil {
					root.logger.Error("write dashboard graph", "error", err)
				}
			})
			root.logger.Info("dashboard available", "url", "http://"+address)
			return http.ListenAndServe(address, mux)
		},
	}
	cmd.Flags().StringVar(&fixturePath, "fixture", "", "Path to an EnvironmentSnapshot JSON file")
	cmd.Flags().StringVar(&address, "listen", "127.0.0.1:8080", "Local address to serve")
	return cmd
}

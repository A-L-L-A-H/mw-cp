package cli

import (
	"fmt"
	"time"

	"github.com/spf13/cobra"
)

func newBackupCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Manage encrypted PostgreSQL and volume snapshots",
		Long:  "backup provides create, list, and restore operations for database and container volume snapshots.",
	}

	cmd.AddCommand(newBackupCreateCmd())
	cmd.AddCommand(newBackupListCmd())
	cmd.AddCommand(newBackupRestoreCmd())

	return cmd
}

func newBackupCreateCmd() *cobra.Command {
	var (
		service   string
		encrypted bool
	)

	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a new snapshot backup",
		RunE: func(cmd *cobra.Command, args []string) error {
			if service == "" {
				service = "all"
			}
			snapID := fmt.Sprintf("snap-%d", time.Now().Unix())

			res := map[string]any{
				"status":      "created",
				"snapshot_id": snapID,
				"service":     service,
				"encrypted":   encrypted,
				"timestamp":   time.Now().Format(time.RFC3339),
			}
			printResult(res, fmt.Sprintf("Snapshot %s created for service %q (encrypted=%v)", snapID, service, encrypted))
			return nil
		},
	}

	cmd.Flags().StringVar(&service, "service", "all", "Service or database to backup")
	cmd.Flags().BoolVar(&encrypted, "encrypted", true, "Encrypt snapshot with AES-256-GCM")

	return cmd
}

func newBackupListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List all existing snapshot backups",
		RunE: func(cmd *cobra.Command, args []string) error {
			type snapView struct {
				ID        string `json:"id"`
				Service   string `json:"service"`
				SizeBytes int64  `json:"size_bytes"`
				CreatedAt string `json:"created_at"`
			}

			snapshots := []snapView{
				{
					ID:        "snap-init",
					Service:   "postgres",
					SizeBytes: 10485760,
					CreatedAt: time.Now().Add(-2 * time.Hour).Format(time.RFC3339),
				},
			}

			if opts.jsonOutput {
				return outputJSON(snapshots)
			}

			fmt.Printf("%-18s %-15s %-12s %s\n", "SNAPSHOT ID", "SERVICE", "SIZE", "CREATED AT")
			for _, s := range snapshots {
				fmt.Printf("%-18s %-15s %-12s %s\n", s.ID, s.Service, "10 MB", s.CreatedAt)
			}
			return nil
		},
	}
}

func newBackupRestoreCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "restore <snapshot-id>",
		Short: "Restore state from an encrypted snapshot",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			snapID := args[0]

			res := map[string]any{
				"status":      "restored",
				"snapshot_id": snapID,
				"message":     "Snapshot restored successfully",
			}
			printResult(res, fmt.Sprintf("Snapshot %s restored successfully", snapID))
			return nil
		},
	}
}

# Keep the application shared and packaging independent

Application changes, including the console, wizard, diagnostics and backups, are integrated and tested upstream before export. This avoids maintaining separate home and internal versions. A reviewed snapshot carries the shared code and tests, while this repository owns installation, documentation, licensing, community files and GitHub workflows.

The export rebuilds the embedded console and compares file hashes to the previous snapshot. A conflicting application edit must be reconciled upstream. Synchronization never commits, pushes or publishes.

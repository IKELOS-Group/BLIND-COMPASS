# Import existing DNS settings

The `blind-compassctl import` command reads BIND zone files, a CoreDNS Corefile, an AdGuard Home YAML file or a supported site inventory. The older name `import-ikelos` remains available. Import is a translation. Review warnings for settings that have no direct equivalent.

## Practice without changing your DNS

From the project root, use a locally built [CLI](../install/native-linux.md) to try the synthetic home zone. All output stays in a new directory.

```sh
work=$(mktemp -d)
mkdir "$work/zones"
cp examples/home.zone "$work/zones/db.home.arpa"
bin/blind-compassctl import --zone-dir "$work/zones" --dry-run
bin/blind-compassctl import --zone-dir "$work/zones" -o "$work/import.yml"
bin/blind-compassctl check -f "$work/import.yml"
```

Look for the local name `printer.home.arpa` in the preview. Check the exit status of validation before using the file. These steps leave the running appliance unchanged.

## Bring your own files

Work on copies. Use `--corefile PATH` with `--zone-dir DIRECTORY` for CoreDNS, `--adguard PATH` for AdGuard Home or `--site PATH` for a compatible inventory. Start with `--dry-run`. The file written with `-o` may contain credentials and must stay private.

Back up the current installation. Compare the result with existing settings, especially listeners, VPN profiles, clients and accounts. Merge the desired records deliberately. See [configuration management](../advanced/api-and-automation.md) before applying changes. To undo an applied migration, restore your [previous backup](backups-and-recovery.md).

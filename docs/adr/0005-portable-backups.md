# Make recovery independent of the original machine

A redacted configuration export omits secrets. A sealed export still depends on the original vault key, which may be lost with the host. A password-protected, encrypted backup must restore service on a replacement machine with only the backup and its password.

Include accounts, credentials, VPN profiles, configuration, local zones and custom rules. Exclude query history by default. Verify integrity before applying a restore, and test replacement-machine recovery as part of release qualification.

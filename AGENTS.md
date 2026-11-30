Test with synthetic messages, separate keys and a disposable database. Never
use an existing paired conversation for automated tests. Do not log message
bodies or credentials, follow redirects with credentials, or relax TLS checks.
See README.org for the verification commands. Keep personal hosts and key
bindings out of the package.

For a setup request, read the README's installation and pairing sections.
First establish whether there is already an authorized bridge. If so, only
set up the client; do not generate or replace server keys. Otherwise identify
the user-controlled host, HTTPS origin, service account, and available MCP
Events support. Don't deploy to a guessed host or edit a live proxy without
authorization. Use the documented `--init` and `--configure` commands; do not
write keys into the repo, a transcript, or command arguments.

Verify `--check-https` separately from `--status`. Hand the user the connector
URL and subscription prompt from the README for the browser and Dot steps.
Do not claim pairing until the authenticated client reports `connected: true`.
Confirm an Emacs round trip only in a test conversation or with the user's
approval of the test message. Report the exact step that is still pending.

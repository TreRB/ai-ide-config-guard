# Fixtures

`safe/` contains a handful of committed "should-NEVER-fire" samples (`.cursorrules`, `package.json`) as a sanity anchor.

The full vulnerable and safe config trees (`.claude/`, `.vscode/`, `mcp.json`, `.env`, etc.) are generated at test-time inside `os.tmpdir()` by the integration suite (`test/integration.test.js`). This is intentional — committing bytes that deliberately contain hook RCE payloads and Unicode smuggling into the repo invites accidental execution on clone.

See `test/helpers.js` for the `makeTmpRepo` / `writeFileP` builders.

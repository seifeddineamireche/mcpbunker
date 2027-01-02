# Changelog

## Unreleased

- `mcpbunker wrap --auto` and `mcpbunker unwrap --auto` also find the servers of Gemini CLI, in `.gemini/settings.json` of the
  project and of the home folder.
- The preset `git` blocks git commands that lose work or rewrite history, such as `git push --force`, `git reset --hard` and
  `git clean -f`.
- The preset `infra` blocks commands and tools that delete servers, clusters, volumes and cloud resources, such as
  `kubectl delete`, `terraform destroy` and `aws ec2 terminate-instances`.
- An entry of `argDenyRules` can set `"caseSensitive": true`, to tell `git branch -D` from `git branch -d`.

No longer blocked:

- Shell loops such as `for f in *.ts; do echo $f; done`, and commands such as `exec node server.js` and `truncate -s 0 app.log`.
  They were taken for SQL. The tools of a database keep every rule.
- Files and prose that mention `wss://example.com`, `bash -c` or `pg_read_file`, with the presets `fetch`, `shell` and `postgres`.
  They follow `inspectTextContent` now, like the other checks. Your own `argDenyRules` can do the same with
  `"storedText": false`.

Now blocked:

- SQL that a shell command gives to a database client in quotes, such as `psql -c "DROP TABLE users"`.
- `true`, `false` and numbers, by an entry of `argDenyRules` with an `argPath`. A rule against `force: true` did nothing before.
- `dropdb`, `mysqladmin drop`, `FLUSHALL` through `redis-cli`, and `dropDatabase()` through `mongosh`.

## 0.1.2 - 2026-12-25

A wrong or misspelled setting in the config now stops MCPBunker with a clear message. Before, it was ignored in silence, which
could leave a rule off.

No longer blocked:

- Text that a tool only stores, such as `content`, `body` or `title`, is no longer searched for SQL, shell commands, paths and
  addresses. It is still searched when the tool or the server may run it, or when the policy sets `inspectTextContent`.

Now blocked:

- Private addresses without a scheme, also after `curl` and `wget`.
- The `.ssh`, `.aws`, `.gnupg` and `.kube` folders of every user, `$HOME` and `%USERPROFILE%` paths, and more private key names.
- Commands split over `command` and `args`, `rm` with separate flags, `find -delete`, `del /s`, `rd /s`, `format`, and more
  forms of `curl` piped to a shell.
- `DELETE` without `FROM`, more forms of `DROP`, and an `UPDATE` that is always true.
- More tools and SQL that change data in read-only mode.
- A vault secret inside a longer Base64 text.

Other fixes:

- A tool call may take 5 minutes, no longer 30 seconds. Change it with `toolCallTimeoutMs`.
- A cancelled call is now cancelled on the server too.
- Very long arguments no longer slow the proxy down.
- `wrap` keeps numbers in `args`.
- Arabic, Hebrew and Persian marks in tool descriptions are not reported as an attack.

## 0.1.1 - 2026-12-24

- MCPBunker is on npm: `npm install -g mcpbunker`. `mcpbunker wrap` writes the exact version from npm into the config, instead
  of the address of a file on GitHub. Configs that 0.1.0 wrapped keep working, and `mcpbunker unwrap` still restores them.

## 0.1.0 - 2026-12-23

First release. MCPBunker is a local firewall between an MCP client, such as Cursor or VS Code, and its MCP servers. It has no
runtime dependencies.

- Checks the arguments of each tool call for destructive SQL, dangerous shell commands, sensitive paths and private network
  addresses.
- Replaces large tool lists with 3 small tools that find and call the others.
- Gives each secret only to the servers that you name, and removes it from their answers.
- `mcpbunker wrap` protects the servers of an existing config, and `mcpbunker unwrap` restores it.

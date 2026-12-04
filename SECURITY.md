# Security and intended use

mcp-lantern reads the configuration files you point it at. By default it starts, contacts and executes nothing, and it makes no network requests. The HTML report loads nothing external.

`--live NAME` is the one exception. It starts the named local server, which runs that server's code with your user's permissions, or sends requests to the named remote server with the headers in your config. It shows what it will do and asks first, passes your own variables only when named with `--pass-env`, requests the tool list and never calls a tool. The empty folder and the short list of variables reduce what a server is handed; they are not a sandbox. Do not use `--live` on a server you do not trust enough to run.

Use it on configuration you own or are authorised to review. It is a defensive review aid, not an exploitation tool, and contains no attack code.

Credentials that mcp-lantern recognises are hidden from terminal, JSON, SARIF, HTML and diff output. Recognition relies on token formats and context (URLs, flag, variable and key names, headers), so it cannot be complete: review a report before sharing it. Versions before 0.2.1 could show credentials passed in `args` or URLs in HTML, JSON and diff output; if you shared such a report, rotate those credentials. If you find a case where a secret still appears, please report it privately to the maintainer before opening a public issue.

Please report vulnerabilities in mcp-lantern itself to the maintainer by email: m11k.08k3@gmail.com.

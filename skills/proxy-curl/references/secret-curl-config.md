# Passing auth material to curl without leaving copies

A cookie, bearer token or session header put on curl's command line shows up in
`ps`, in shell history and in transcripts. Pass it through a curl config (`-K`)
instead, and keep that config out of every synced tree.

## Prefer stdin

```bash
printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -K - [other options] URL
```

`printf` is a shell builtin, so the value never appears in a process argument
list. `-K -` reads the config from stdin, so send the request body with
`--data-binary @file`, not stdin.

## When a config file is needed

Create it in a private directory **outside** `~/Shared` and every lane or run
directory. A sync agent copies a file while it exists and can leave
`*.sync-conflict-*` copies behind after you unlink the original, even when the
file is mode 600. That has left auth-header lines in a synced run directory.

```bash
cfgdir="$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/curlcfg.XXXXXX")"   # mode 0700
trap 'rm -rf "$cfgdir"' EXIT
( umask 077; printf 'header = "Cookie: %s"\n' "$cookie_value" > "$cfgdir/auth" )
curl -K "$cfgdir/auth" [other options] URL
```

`$XDG_RUNTIME_DIR` is a per-user tmpfs when it is set. The session scratchpad is
also fine. Never use a lane `working/` or `_runs/` directory.

## Quote values correctly

In a curl config, a double-quoted value treats backslash as an escape character.
Escape `\` as `\\` and `"` as `\"` before you write a value. Otherwise a cookie
holding JSON or a quote is silently cut short or rejected:

```bash
esc=${value//\\/\\\\}; esc=${esc//\"/\\\"}
printf 'header = "Cookie: %s"\n' "$esc"
```

An unquoted value ends at the first whitespace, so always quote header values.

## If a copy already landed in a synced tree

Securely remove the copies your own run created, including any
`*.sync-conflict-*` siblings, for example with `shred -u`. Treat the value as
exposed and rotate it. Report copies left by other runs to Ryushe instead of
deleting them.

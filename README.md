# ipgo

Local IP geolocation lookup: one binary, one database file, no network.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/heibailouzhu/IPGo/main/install.sh | sh
```

The script detects your OS/architecture (macOS/Linux, amd64/arm64),
downloads the matching release binary, verifies its checksum, and
installs it to `/usr/local/bin`. Windows: download the
`ipgo-windows-*.zip` from Releases. The database file `ipgo.db` is
distributed separately.

```sh
ipgo 61.144.235.160        # pretty JSON by default
ipgo -t 8.8.8.8            # one-line text
echo 1.1.1.1 | ipgo        # batch: one compact JSON per line
ipgo                       # egress IP and its geolocation
ipgo version
```

The database file `ipgo.db` is looked up in this order: `--db` flag,
`IPGO_DB` environment variable, next to the binary, `~/.ipgo/ipgo.db`.

This repository contains only code: the `.ipgo` format library and the
CLI. It contains no IP data. Database files are built separately and
distributed with their own data licenses and attribution.

Format specification: [docs/format.md](docs/format.md).

License: Apache-2.0.

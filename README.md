# Checkmk Snapshot Tool

Take snapshots of all current **host and service problems** from Checkmk and compare them in a web interface: before, during and after maintenance windows, migrations, failover tests or incidents.

- Single Python file, standard library only, no installation
- Read-only access through the Checkmk REST API
- Fetches problems only, so it stays usable in large environments
- Results are stored locally in SQLite

> The web interface is currently in **German**.

![Screenshot with demo data](screenshot.png)

## Features

- **Snapshots** manually or automatically every *n* minutes
- **Compare any two snapshots:** new, changed, invisible, host down, fixed, unchanged
- **Status cards** for DOWN, UNREACH, CRIT, WARN, UNKNOWN: open, in downtime, acknowledged, total
- **Distributed monitoring:** detects sites that return no data, so missing problems are not reported as fixed
- **Filter and group** by service, site, or both; full-text search
- **Event markers** in the timeline (e.g. "maintenance started")
- **Export** as CSV or as a standalone HTML report
- **Direct links** to hosts and services in Checkmk
- Optional switch to **hide Kubernetes objects** from all statistics

## Requirements

- Python 3.8 or newer
- Checkmk with REST API 1.0
- A Checkmk user that can read the hosts and services in question (read-only permissions are recommended). You only see what this user is allowed to see.

## Quick start

Set the connection with environment variables, so no credentials end up in the file:

```bash
export CMK_URL="https://checkmk.example.com/mysite"   # without /check_mk
export CMK_USER="your.user"
python3 cmk_snapshot.py                               # asks for the password
```

PowerShell:

```powershell
$env:CMK_URL  = "https://checkmk.example.com/mysite"
$env:CMK_USER = "your.user"
python cmk_snapshot.py
```

Then open <http://127.0.0.1:8080>.

You can also edit the `CONFIG` block at the top of the script. Environment variables take precedence. Both password logins and automation users (secret as password) use the same two settings. Accounts that require SAML or two-factor authentication have not been tested.

### Typical workflow

1. Take a snapshot **Vorher** (before).
2. Set an event marker when the work starts.
3. Take snapshots **Während** (during), manually or with *Auto starten*.
4. Take a snapshot **Nachher** (after).
5. Select A and B under *Vergleich* and export the result if needed.

## Configuration

| Setting | Default | Description |
|---|---|---|
| `CMK_URL` | – | URL of the (central) site, without `/check_mk` |
| `CMK_USER` | – | Checkmk user |
| `CMK_PASSWORD` | empty | Empty: asked at startup and not stored |
| `CMK_WEB_URL` | `CMK_URL` | Base URL for links opened in the browser |
| `CMK_SITES` | empty | `siteid:probehost,siteid2:probehost2` |
| `SERVICE_STATES` | `1,2,3` | 1 = WARN, 2 = CRIT, 3 = UNKNOWN |
| `HOST_REGEX` | empty | Only fetch matching host names, e.g. `^(srv\|db)-` |
| `K8S_REGEX` | `^(pod\|cronjob)_` | Host names affected by the Kubernetes switch; empty disables it |
| `CMK_CA_FILE` | empty | Custom CA certificate (PEM) |
| `CMK_VERIFY_TLS` | `1` | `0` disables TLS verification (not recommended) |
| `CMK_USE_PROXY` | `0` | `1` uses the system proxy |
| `CMK_TIMEOUT` | `110` | Timeout per request in seconds |
| `CMK_PARALLEL` | `4` | Number of sites queried in parallel |
| `BIND` | `127.0.0.1` | Listen address of the web interface |
| `PORT` | `8080` | Port of the web interface |
| `APP_USER` | `snapshot` | User for the web interface |
| `APP_PASSWORD` | empty | Required if `BIND` is not localhost |
| `DB_PATH` | next to the script | SQLite database, default `cmk_snapshot.db` |

### Distributed monitoring

A site that is unreachable simply returns no data. Without further checks, its problems would look fixed. List your sites in `CMK_SITES`, each with a **probe host** that is definitely monitored there. If the probe host is not visible, the site is marked as "no data".

If you list a site without a probe host, the tool remembers one from the first successful snapshot.

## How to read the results

| Category | Meaning |
|---|---|
| Neu | Problem in B, not in A |
| Geändert | Different state in A and B |
| Unsichtbar | Site delivered no data in B |
| Host down | Service hidden because its host is down in B |
| Behoben | No longer in the problem list in B |
| Unverändert | Same state in A and B |

Status cards: **open** = neither in downtime nor acknowledged. Objects that are both count in both columns.

## Limitations

- Only problems are stored: hosts that are DOWN or UNREACH, and non-OK services **on hosts that are UP**. Services on failed hosts are not counted individually.
- Soft states are included and marked as `soft`.
- Plugin output is truncated to 300 characters.
- The HTML report shows up to 500 rows per detail table. The CSV export is complete.
- This is a snapshot tool, not a replacement for Checkmk's history or availability reports.

## Security

- The tool listens on localhost by default.
- For access from other machines set `BIND=0.0.0.0` and `APP_PASSWORD`. The built-in web server speaks **plain HTTP**: use an SSH tunnel or a TLS reverse proxy. Behind a reverse proxy, set `APP_PASSWORD`.
- The database and exports contain host names and check output. Treat them as internal data and do not commit them.
- If you store a password in the script, restrict the file permissions (`chmod 600`) and never publish that copy.
- Before each snapshot the login is checked with a single request. If it is rejected, automatic snapshots stop, to avoid locking the account.

## API endpoints used

- `GET /check_mk/api/1.0/version`
- `POST /check_mk/api/1.0/domain-types/{host,service}/collections/all` (falls back to `GET` on 404/405)

## Disclaimer

Community project, not affiliated with or supported by Checkmk GmbH. Use at your own risk and try it on your environment before you rely on it.

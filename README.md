# jlogtriage

**Triage Tomcat, WildFly/JBoss, and Java application logs in seconds.**

![jlogtriage demo](assets/jlogtriage-demo.gif)

Point it at `catalina.out`, `server.log`, or an app log and get a grouped report of exceptions, timeouts, HikariCP pool exhaustion, JVM/OOM, SSL handshake failures, Spring Boot startup failures, and deploy errors — with secrets redacted.

This tool is for **application logs** (Java / Spring / Tomcat / WildFly), not OS syslog.

People searching for *HikariCP Connection is not available*, *catalina.out ERROR*, *OutOfMemoryError*, or *SSLHandshakeException* can paste a log and see what is failing most.

## Install

Requires **Python 3.11+**. Stdlib only — no third-party dependencies.

```bash
# from GitHub
pip install git+https://github.com/Roamil-Ahmad/jlogtriage.git

# or clone (dev)
git clone https://github.com/Roamil-Ahmad/jlogtriage.git
cd jlogtriage
pip install -e .
```

PyPI (when published):

```bash
pip install jlogtriage
```

Build a release artifact locally:

```bash
python -m pip install build
python -m build
# dist/jlogtriage-*.whl ready for twine upload
```

## 30-second example

```bash
jlogtriage path/to/catalina.out
```

Sample output:

```text
jlogtriage report
============================================================
Events scanned : 12
Levels         : ERROR=6, WARN=2, INFO=4
Fail signal    : yes

Top 10 issues
------------------------------------------------------------
 1. [hikaricp] x2 pool=springHikariCP2  HikariCP pool issue (springHikariCP2)
    first=2026-12-05 12:05:30.500 | last=2026-12-05 12:06:00.000
    sample: ... Connection is not available, request timed out after 30000ms.

 2. [timeout] x2  Read timed out
 3. [exception] x2  java.net.SocketTimeoutException @ com.example.app.PaymentClient.call
```

JSON / CI:

```bash
jlogtriage --json --top 20 app.log
echo $?   # 1 if fail signal, else 0
jlogtriage --no-fail app.log
```

Gzip + stdin:

```bash
python -m jlogtriage server.log.gz
zcat catalina.out.gz | jlogtriage -
```

## Features

### HTML report

```bash
jlogtriage app.log --html report.html
```

Self-contained file — open in a browser, share with the team, no install needed.

### Live follow (`tail -f` style)

```bash
jlogtriage --follow app.log
jlogtriage --follow --poll 0.5 --html live.html app.log
```

Press Ctrl+C to stop. Cumulative report refreshes as new lines arrive.

### Time window

```bash
jlogtriage app.log --since 1h
jlogtriage app.log --since 30m
jlogtriage app.log --between "2026-12-05 10:00:00" "2026-12-05 12:00:00"
```

Events without a parseable timestamp are kept (safer for mixed layouts).

### Watchlist patterns

```bash
jlogtriage app.log --pattern "FonePay|debit" --pattern "HikariPool"
```

Matches are reported as `kind=watchlist`.

### Multi-file compare

```bash
jlogtriage --compare node1.log node2.log --html compare.html
```

Per-source top issues plus overlapping fingerprints across nodes.

## What it detects

| Kind | Examples |
|------|----------|
| Exceptions | Fingerprint = exception class + first app stack frame; counts + first/last seen |
| Timeouts | `SocketTimeoutException`, `Read timed out`, `request timed out`, `Connection timed out` |
| HikariCP | `SQLTransientConnectionException`, `Connection is not available…`, leak detection; pool name when present |
| Deploy | WildFly `WFLYSRV*`, `DEPLOYMENTS IN ERROR`, Tomcat `FAIL - Application` |
| JVM / GC | `OutOfMemoryError`, Java heap space, Metaspace, GC overhead limit |
| SSL | `SSLHandshakeException`, PKIX path building failed, cert path errors |
| Thread pool | `RejectedExecutionException`, task rejected from executor |
| Spring Boot | `APPLICATION FAILED TO START`, ApplicationContext / DataSource / connector failures |
| Watchlist | Custom `--pattern` regexes |
| Levels | `ERROR` / `SEVERE` / `FATAL` (and WARN/INFO counts) |

Before any report, lines are redacted for `password=`, JDBC passwords, `Authorization` / Bearer tokens, and common API key patterns.

## Flags

| Flag | Meaning |
|------|---------|
| `paths…` | Log files (`.log`, `.out`, `.gz`). `-` = stdin. Default: stdin |
| `--json` | Machine-readable report |
| `--html FILE` | Write self-contained HTML report |
| `--top N` | Limit issue list (default 10) |
| `--since DURATION` | Relative window: `30m`, `1h`, `2d` |
| `--between START END` | Absolute window |
| `--pattern REGEX` | Watchlist (repeatable) |
| `--compare` | Side-by-side multi-file triage |
| `--follow` | Live follow one on-disk file |
| `--poll SEC` | Follow poll interval (default 1.0) |
| `--no-fail` | Always exit `0` |
| `--version` | Print version |

Exit codes: `0` clean, `1` fail signal, `2` usage / missing file.

## Tests

```bash
python -m unittest discover -s tests -v
```

## GitHub topics

`java` · `logs` · `tomcat` · `wildfly` · `jboss` · `hikaricp` · `devops` · `cli` · `log-analysis` · `ssl` · `oom`

## Roadmap

- Optional thread-dump helpers
- Richer HTML charts
- PyPI continuous release

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and detector PRs welcome — please use **synthetic** logs only (no production hosts, customer data, or employer specifics).

## License

[MIT](LICENSE)

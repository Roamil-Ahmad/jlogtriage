# jlogtriage

**Triage Tomcat, WildFly/JBoss, and Java application logs in seconds.**

Point it at `catalina.out`, `server.log`, or an app log and get a grouped report of exceptions, timeouts, HikariCP pool exhaustion, and deploy failures — with secrets redacted.

People searching for *HikariCP Connection is not available*, *catalina.out ERROR*, or *WildFly server.log exception* can paste a log and see what is failing most.

## 30-second example

```bash
pip install -e .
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

JSON for scripts and CI:

```bash
jlogtriage --json --top 20 app.log
echo $?   # 1 if ERROR/SEVERE/FATAL or pool/timeout signal, else 0
jlogtriage --no-fail app.log   # always exit 0
```

Also works as a module and on gzipped logs / stdin:

```bash
python -m jlogtriage server.log.gz
zcat catalina.out.gz | jlogtriage -
```

## What it detects

| Kind | Examples |
|------|----------|
| Exceptions | Fingerprint = exception class + first app stack frame; counts + first/last seen |
| Timeouts | `SocketTimeoutException`, `Read timed out`, `request timed out`, `Connection timed out` |
| HikariCP | `SQLTransientConnectionException`, `Connection is not available, request timed out after`, leak detection; pool name when present |
| Deploy | WildFly `WFLYSRV*`, `DEPLOYMENTS IN ERROR`, Tomcat `FAIL - Application` |
| Levels | `ERROR` / `SEVERE` / `FATAL` (and WARN/INFO counts) |

Before any report, lines are redacted for `password=`, JDBC passwords, `Authorization` / Bearer tokens, and common API key patterns.

## Install

Requires **Python 3.11+**. Stdlib only — no third-party dependencies.

```bash
git clone https://github.com/Roamil-Ahmad/jlogtriage.git
cd jlogtriage
pip install -e .
```

Run tests:

```bash
python -m unittest discover -s tests -v
```

## Flags

| Flag | Meaning |
|------|---------|
| `paths…` | Log files (`.log`, `.out`, `.gz`). `-` = stdin. Default: stdin |
| `--json` | Machine-readable report |
| `--top N` | Limit issue list (default 10) |
| `--no-fail` | Always exit `0` |
| `--version` | Print version |

Exit codes: `0` clean, `1` fail signal, `2` usage / missing file.

## GitHub topics

`java` · `logs` · `tomcat` · `wildfly` · `jboss` · `hikaricp` · `devops` · `cli` · `log-analysis`

## Roadmap (good first issues / PRs)

- HTML summary dashboard
- Live `tail -f` style follow mode
- Optional thread-dump helpers

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Bug reports and detector PRs welcome — please use **synthetic** logs only (no production hosts, customer data, or employer specifics).

## License

[MIT](LICENSE)

# clickhouse-ranger-agent

JVM agent hosting the official Ranger plugin (service type `clickhouse`).
ClickHouse (C++) asks it "is this allowed?" over a local TCP socket. Fail-closed everywhere.

## Build

**Prerequisites:**
- JDK 11+ (Ranger 2.5.0 compiles with JDK 11 and 2.9.0 with JDK 17)
- Maven 3.6+

**Standalone build:**
```bash
# From ClickHouse/java/clickhouse-ranger-agent/
mvn -q package -DskipTests                           # Uses Ranger 2.5.0 (default)
mvn -q package -DskipTests -Dranger.version=2.9.0    # Build with Ranger 2.9.0
```

**ClickHouse CMake integration:**
```bash
# From ClickHouse/ root (included in default build, needs Maven)
ninja -C build clickhouse                           # Builds C++ + Java jar
# Or change Ranger version:
cmake -B build -DRANGER_VERSION=2.9.0 && ninja -C build clickhouse
```

Output: `target/clickhouse-ranger-agent.jar` (shaded jar, ~88MB)

**Note:** The jar is part of the ClickHouse distribution. Whether Ranger is used at runtime
is controlled by `config.xml` (`ranger.enabled=true/false`), not at build time.

## Run
    java -cp <conf_dir>:target/clickhouse-ranger-agent.jar com.acceldata.clickhouse.ranger.AgentMain [--daemon]
`<conf_dir>` is `ranger.agent.conf_dir` (the Ambari mpack writes `ranger-clickhouse-security.xml`, `ranger-clickhouse-audit.xml`
and `ranger-clickhouse-policymgr-ssl.xml` there). The repo ships no config files; for a manual run create the three files
yourself, plus a `core-site.xml` if Kerberos is used. Tags are not used; to silence tag noise set
`ranger.plugin.clickhouse.disable.tag.retriever` and `ranger.plugin.clickhouse.disable.tag.policy.evaluation` to `true`
in `ranger-clickhouse-security.xml`.
Options (-D): agent.host=127.0.0.1, agent.port=9092, agent.principal + agent.keytab (Kerberos keytab login;
without them the kinit ticket cache is used), agent.log.decisions (default false: one INFO line per decision).
If Kerberos is enabled (core-site.xml) and login fails, the agent exits instead of silently using SIMPLE auth.

## Logging
The agent logs at WARN to stderr (`src/main/resources/logback.xml`, packaged in the jar); stdout is reserved for the
`READY` line. DEBUG is expensive (~10 ms CPU per check in Ranger's debug paths), so keep it off in production.
To debug, restart the agent with one of (e.g. in `ranger.agent.jvm_opts`):
- `-DLOG_LEVEL=DEBUG` - root level, quick and noisy;
- `-Dagent.log.decisions=true` - one INFO line per decision (`CHECK user=... -> ALLOW/DENY`), needs INFO to be visible
  via java.util.logging (its default), independent of logback;
- `-Dlogback.configurationFile=/path/logback.xml` - your own config, e.g. DEBUG only for
  `org.apache.ranger.plugin.policyengine`. A `logback.xml` in `ranger.agent.conf_dir` also overrides the packaged one.
Check which slf4j binding is active in a deployed jar: the agent prints "Actual binding is of type [...]" on stderr at
start when several are on the classpath (`mvn dependency:tree | grep -E 'logback|slf4j|log4j'` shows them at build time).

## Test the IPC by hand (needs a running agent)
    printf 'PING\n' | nc 127.0.0.1 9092
    printf 'CHECK\tclickhouse\tSELECT\tdb1\tt1\t\n' | nc 127.0.0.1 9092           # -> ALLOW / DENY<TAB>reason
    printf 'CHECK\tclickhouse\tDROP TABLE\tdb1\tsecret\t\n' | nc 127.0.0.1 9092
    printf 'CHECK\tbob\tTRUNCATE\tdb1\tt1\t\n' | nc 127.0.0.1 9092               # unmapped -> DENY

## Protocol (one line in, one line out, TAB-separated)
    CHECK  user  privileges  database  table  column  [groups [parameter [clientIp]]]  -> ALLOW | DENY<TAB>reason
    PING -> PONG        REFRESH -> OK
privileges = comma-separated ClickHouse privilege names; ALL must be allowed. Empty table/column = not given.
Database is required, except global SHOW DICTIONARIES / UNDROP TABLE, evaluated as `{database=*}` (per-database deny
policies are not consulted for them). Other global checks (SHOW DATABASES / TABLES / COLUMNS) are denied, so ClickHouse
checks each database instead. Unmapped privilege => DENY.

## Privilege mapping (MVP) - see PrivilegeMapper
SELECT->select, INSERT->insert, ALTER UPDATE->update, ALTER DELETE->delete, other ALTER*->alter,
CREATE*/DROP*/SHOW* (database/table/view/dictionary)->create/drop/show. Everything else => DENY.

## Offline self test (no Ranger/Hadoop needed)
    javac -d /tmp/t src/main/java/com/acceldata/clickhouse/ranger/{AccessChecker,PrivilegeMapper,RequestHandler,IpcServer}.java \
          src/test/java/com/acceldata/clickhouse/ranger/ProtocolSelfTest.java
    java -cp /tmp/t com.acceldata.clickhouse.ranger.ProtocolSelfTest

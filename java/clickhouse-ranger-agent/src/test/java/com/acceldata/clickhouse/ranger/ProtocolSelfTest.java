package com.acceldata.clickhouse.ranger;

import static org.junit.Assert.assertTrue;

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.Timeout;

/**
 * Hermetic protocol test (no Ranger/Hadoop, no fixed ports): an in-process fake {@link AccessChecker} plus loopback TCP on an
 * ephemeral port. Every {@code eq} failure is collected and reported, with its label, when the test method ends.
 */
public class ProtocolSelfTest {
    /** A hung socket test must fail, not block the build. */
    @Rule
    public Timeout testTimeout = Timeout.seconds(60);

    final List<String> failures = Collections.synchronizedList(new ArrayList<>());
    Fake f;
    RequestHandler h;

    @Before
    public void setUp() {
        f = new Fake();
        h = new RequestHandler(f);
    }

    @After
    public void assertNoFailures() {
        assertTrue(failures.size() + " check(s) failed:\n  " + String.join("\n  ", failures), failures.isEmpty());
    }

    void eq(String name, Object expected, Object actual) {
        if (!Objects.equals(expected, actual)) {
            failures.add(name + ": expected <" + expected + "> but was <" + actual + ">");
        }
    }

    /** Fake policy: clickhouse may do everything except drop on db1.secret; admin only select/show; error user throws. */
    static class Fake implements AccessChecker {
        List<String> calls = new ArrayList<>();
        List<String> resources = new ArrayList<>();
        List<String> ips = new ArrayList<>();
        public boolean isAllowed(String user, Set<String> groups, String a, Map<String, String> res, String clientIp) {
            ips.add(clientIp);
            String db = res.get("database"), t = res.get("table"), c = res.get("column");
            calls.add(user + "/" + a + "/" + db + "/" + t + "/" + c + "/" + groups);
            resources.add(a + " " + res);
            if (user.equals("boom")) throw new RuntimeException("x");
            if (user.equals("clickhouse")) return !(a.equals("drop") && "secret".equals(t));
            if (user.equals("admin")) return a.equals("select") || a.equals("show");
            return false;
        }
        public void refreshPolicies() { calls.add("refresh"); }
    }

    /** PrivilegeMapper: ClickHouse privilege name -> Ranger access type. */
    @Test
    public void testPrivilegeMapper() throws Exception {
        eq("map SELECT", "select", PrivilegeMapper.map("SELECT"));
        eq("map insert (lowercase)", "insert", PrivilegeMapper.map("insert"));
        eq("map ALTER UPDATE", "update", PrivilegeMapper.map("ALTER UPDATE"));
        eq("map ALTER_DELETE", "delete", PrivilegeMapper.map("ALTER_DELETE"));
        eq("map ALTER ADD COLUMN", "alter", PrivilegeMapper.map("ALTER ADD COLUMN"));
        eq("map ALTER_TABLE group unmapped", null, PrivilegeMapper.map("ALTER_TABLE"));
        eq("map ALTER USER serviceadmin", "serviceadmin", PrivilegeMapper.map("ALTER USER"));
        eq("map CREATE TABLE", "create", PrivilegeMapper.map("CREATE TABLE"));
        eq("map CREATE USER serviceadmin", "serviceadmin", PrivilegeMapper.map("CREATE USER"));
        eq("map DROP DATABASE", "drop", PrivilegeMapper.map("DROP DATABASE"));
        eq("map SHOW TABLES", "show", PrivilegeMapper.map("SHOW TABLES"));
        eq("map SHOW USERS serviceadmin", "serviceadmin", PrivilegeMapper.map("SHOW USERS"));
        eq("map TRUNCATE", "update", PrivilegeMapper.map("TRUNCATE"));
        eq("map ROLE ADMIN unmapped", null, PrivilegeMapper.map("ROLE ADMIN"));
        eq("map SYSTEM RELOAD serviceadmin", "serviceadmin", PrivilegeMapper.map("SYSTEM RELOAD CONFIG"));
        eq("map ALL unmapped", null, PrivilegeMapper.map("ALL"));
        eq("map null", null, PrivilegeMapper.map(null));
        eq("mapAll list", Arrays.asList("update", "delete"), PrivilegeMapper.mapAll("ALTER UPDATE,ALTER DELETE"));
        eq("mapAll one bad => null", null, PrivilegeMapper.mapAll("SELECT,ROLE ADMIN"));
        eq("mapAll empty => null", null, PrivilegeMapper.mapAll(" "));
    }

    /** Allow/deny decisions, multi-privilege, no-database (global) checks and table functions. */
    @Test
    public void testDecisions() throws Exception {
        eq("PING", "PONG", h.handle("PING"));
        eq("REFRESH", "OK", h.handle("REFRESH"));
        eq("allow", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\t"));
        eq("deny by policy", "DENY\tdenied by Ranger: drop", h.handle("CHECK\tclickhouse\tDROP TABLE\tdb1\tsecret\t"));
        eq("allow other priv on secret", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tsecret\t"));
        eq("admin insert denied", "DENY\tdenied by Ranger: insert", h.handle("CHECK\tadmin\tINSERT\tdb1\tt1\t"));
        eq("multi priv all allowed", "ALLOW", h.handle("CHECK\tadmin\tSELECT,SHOW TABLES\tdb1\tt1\t"));
        eq("multi priv one denied", "DENY\tdenied by Ranger: insert", h.handle("CHECK\tadmin\tSELECT,INSERT\tdb1\tt1\t"));
        eq("unmapped privilege", "DENY\tprivilege not supported: ROLE ADMIN", h.handle("CHECK\tclickhouse\tROLE ADMIN\tdb1\tt1\t"));
        eq("SELECT no database", "DENY\tprivilege requires a database or table: SELECT", h.handle("CHECK\tclickhouse\tSELECT\t\t\t"));
        eq("INSERT no database", "DENY\tprivilege requires a database or table: INSERT", h.handle("CHECK\tclickhouse\tINSERT\t\t\t"));
        // Global SHOW DICTIONARIES / UNDROP TABLE (no database) are evaluated as {database=*}
        f.resources.clear();
        eq("global SHOW DICTIONARIES", "ALLOW", h.handle("CHECK\tadmin\tSHOW DICTIONARIES\t\t\t"));
        eq("global SHOW DICTIONARIES resource", Arrays.asList("show {database=*}"), f.resources);
        eq("global SHOW DICTIONARIES denied", "DENY\tdenied by Ranger: show", h.handle("CHECK\tnobody\tSHOW DICTIONARIES\t\t\t"));
        f.resources.clear();
        eq("global UNDROP TABLE", "ALLOW", h.handle("CHECK\tclickhouse\tUNDROP TABLE\t\t\t"));
        eq("global UNDROP TABLE resource", Arrays.asList("create {database=*}"), f.resources);
        eq("global UNDROP TABLE denied", "DENY\tdenied by Ranger: create", h.handle("CHECK\tadmin\tUNDROP TABLE\t\t\t"));
        eq("global SHOW DICTIONARIES with table is malformed", "DENY\tprivilege requires a database or table: SHOW DICTIONARIES", h.handle("CHECK\tadmin\tSHOW DICTIONARIES\t\tt1\t"));
        // Other global SHOW checks are denied before the plugin
        for (String g : new String[]{"SHOW", "SHOW DATABASES", "SHOW TABLES", "SHOW COLUMNS"}) {
            f.resources.clear();
            eq("global " + g + " denied", "DENY\tprivilege requires a database or table: " + g, h.handle("CHECK\tadmin\t" + g + "\t\t\t"));
            eq("global " + g + " no plugin call", 0, f.resources.size());
        }
        eq("empty list item", true, h.handle("CHECK\tclickhouse\tSELECT,\tdb1\tt1\t").startsWith("DENY"));
        String[][] nodb = {
            {"CREATE FUNCTION", "", "create {global=*}"},
            {"DROP FUNCTION", "", "drop {global=*}"},
            {"SYSTEM RELOAD CONFIG", "", "serviceadmin {global=*}"},
            {"CREATE USER", "", "serviceadmin {global=*}"},
            {"CREATE ROW POLICY", "", "serviceadmin {global=*}"},
            {"SYSTEM RESTART REPLICA", "db1\tt1", "serviceadmin {global=*}"},
            {"CLUSTER", "", "cluster {global=*}"},
            {"TABLE ENGINE", "", "create {table_engine=Memory}", "Memory"},
            {"NAMED COLLECTION", "", "source {named_collection=nc1}", "nc1"},
            {"CREATE NAMED COLLECTION", "", "create {named_collection=nc1}", "nc1"},
            {"DROP NAMED COLLECTION", "", "drop {named_collection=nc1}", "nc1"},
            {"S3", "", "source {storage-type=S3}"},
            {"URL", "", "source {storage-type=URL}"},
            {"CREATE TEMPORARY TABLE", "", "create {database=*, table=*, column=*}"},
        };
        for (String[] c : nodb) {
            f.resources.clear();
            String db = c[1].isEmpty() ? "\t" : c[1];
            String param = c.length > 3 ? c[3] : "";
            String r = h.handle("CHECK\tclickhouse\t" + c[0] + "\t" + db + "\t\t\t" + param);
            eq("no-db " + c[0], "ALLOW", r);
            eq("no-db resource " + c[0], Arrays.asList(c[2]), f.resources);
        }
        f.resources.clear();
        eq("table function s3(): temp table + S3", "ALLOW", h.handle("CHECK\tclickhouse\tCREATE TEMPORARY TABLE,S3\t\t\t"));
        eq("table function resources", Arrays.asList("create {database=*, table=*, column=*}", "source {storage-type=S3}"), f.resources);
        eq("table function one denied", "DENY\tdenied by Ranger: source", h.handle("CHECK\tadmin\tS3\t\t\t"));
    }

    /** Implicit SELECT on allowlisted system tables never reaches Ranger; the rest does. */
    @Test
    public void testImplicitSystemTables() throws Exception {
        // implicit SELECT on allowlisted system tables: never reaches Ranger (user "nobody" has no policy)
        f.calls.clear();
        for (String t : new String[]{"one", "contributors", "licenses", "time_zones", "collations", "formats", "privileges",
                "data_type_families", "database_engines", "table_engines", "table_functions",
                "aggregate_function_combinators", "functions", "databases",
                "tables", "columns", "settings", "current_roles", "enabled_roles", "quota_usage"})
            eq("implicit system." + t, "ALLOW", h.handle("CHECK\tnobody\tSELECT\tsystem\t" + t + "\t"));
        eq("implicit column-level", "ALLOW", h.handle("CHECK\tnobody\tSELECT\tsystem\ttables\tname"));
        eq("implicit: Ranger not called", 0, f.calls.size());
        String[] notImplicit = {"query_log", "users", "roles", "row_policies", "settings_profiles", "quotas",
                "masking_policies", "user_query_log", "jemalloc_bins", "zookeeper", "Tables",
                "disk_types", "dictionary_layouts", "completions"};
        for (String t : notImplicit)
            eq("not implicit system." + t, "DENY\tdenied by Ranger: select", h.handle("CHECK\tnobody\tSELECT\tsystem\t" + t + "\t"));
        eq("INSERT system.one goes to Ranger", "DENY\tdenied by Ranger: insert", h.handle("CHECK\tnobody\tINSERT\tsystem\tone\t"));
        eq("ALTER UPDATE system.tables goes to Ranger", "DENY\tdenied by Ranger: update", h.handle("CHECK\tnobody\tALTER UPDATE\tsystem\ttables\t"));
        eq("other db same table name", "DENY\tdenied by Ranger: select", h.handle("CHECK\tnobody\tSELECT\tSystem\tone\t"));
        eq("information_schema untouched", "DENY\tdenied by Ranger: select", h.handle("CHECK\tnobody\tSELECT\tinformation_schema\ttables\t"));
        eq("system db-level select goes to Ranger", "DENY\tdenied by Ranger: select", h.handle("CHECK\tnobody\tSELECT\tsystem\t\t"));
        eq("mixed: implicit + denied", "DENY\tdenied by Ranger: insert", h.handle("CHECK\tnobody\tSELECT,INSERT\tsystem\tone\t"));
        eq("mixed: implicit + allowed", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT,INSERT\tsystem\tone\t"));
    }

    /** Malformed requests, backend exceptions, groups, and the optional trailing clientIp/parameter fields. */
    @Test
    public void testRequestParsingAndErrorPaths() throws Exception {
        eq("column without table", true, h.handle("CHECK\tclickhouse\tSELECT\tdb1\t\tc1").startsWith("DENY"));
        eq("too few fields", true, h.handle("CHECK\tclickhouse\tSELECT").startsWith("DENY\tbad request"));
        eq("unknown command", "DENY\tunknown command", h.handle("HELLO"));
        eq("empty line", "DENY\tempty request", h.handle(""));
        eq("backend exception => DENY", "DENY\tinternal error", h.handle("CHECK\tboom\tSELECT\tdb1\tt1\t"));
        f.calls.clear();
        h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc1\tg1, g2");
        eq("groups passed", 1, f.calls.size());
        eq("call content", true, f.calls.get(0).startsWith("clickhouse/select/db1/t1/c1/[") && f.calls.get(0).contains("g1") && f.calls.get(0).contains("g2"));

        // optional trailing clientIp field: CHECK user priv db table col groups parameter clientIp
        f.ips.clear();
        eq("clientIp IPv4", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc1\t\t\t10.1.2.3"));
        eq("clientIp IPv4 passed", "10.1.2.3", f.ips.get(0));
        f.ips.clear();
        eq("clientIp IPv6", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc1\t\t\t2001:db8::1"));
        eq("clientIp IPv6 passed", "2001:db8::1", f.ips.get(0));
        h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\t\t\t\t::1");
        eq("clientIp IPv6 loopback passed", "::1", f.ips.get(1));
        f.ips.clear();
        eq("clientIp empty", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc1\t\t\t"));
        eq("clientIp empty => null", Arrays.asList((String) null), f.ips);
        f.ips.clear();
        eq("old 6-field line", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\t"));
        eq("old 8-field line", "ALLOW", h.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc1\tg1\t"));
        eq("old lines => no client ip", Arrays.asList((String) null, (String) null), f.ips);
        f.ips.clear(); f.resources.clear();
        eq("clientIp does not shift parameter", "ALLOW", h.handle("CHECK\tclickhouse\tTABLE ENGINE\t\t\t\t\tMemory\t192.168.0.7"));
        eq("parameter still parsed", Arrays.asList("create {table_engine=Memory}"), f.resources);
        eq("parameter case clientIp", "192.168.0.7", f.ips.get(0));
    }

    /** CHECKB: one decision per column, same semantics as CHECK per column. */
    @Test
    public void testBatchCheck() throws Exception {
        Fake bf = new Fake() {
            @Override public boolean isAllowed(String user, Set<String> groups, String a, Map<String, String> res, String clientIp) {
                super.isAllowed(user, groups, a, res, clientIp);
                return !"secret".equals(res.get("column")) && !user.equals("nobody");
            }
        };
        RequestHandler bh = new RequestHandler(bf);
        eq("batch all allowed", "BATCH\tAAA", bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\tb\tc"));
        bf.calls.clear();
        eq("batch mixed keeps order", "BATCH\tADA", bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\tsecret\tc"));
        eq("batch evaluates every column", 3, bf.calls.size());
        bf.calls.clear();
        eq("batch stopOnDeny skips the rest", "BATCH\tADD", bh.handle("CHECKB\t1\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\tsecret\tc"));
        eq("batch stopOnDeny does not evaluate after deny", 2, bf.calls.size());
        eq("batch single column", "BATCH\tA", bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta"));
        eq("batch matches CHECK per column", bh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tsecret").startsWith("DENY") ? 'D' : 'A',
            bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\tsecret").charAt(6));
        eq("batch user denied", "BATCH\tDD", bh.handle("CHECKB\t0\tnobody\tSELECT\tdb1\tt1\t\t\t\ta\tb"));
        eq("batch empty column => D", "BATCH\tAD", bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\t"));
        eq("batch no columns", true, bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t").startsWith("DENY\tbad request"));
        eq("batch no table", "DENY\ttable required for a column batch", bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\t\t\t\t\ta"));
        eq("batch no user", "DENY\tuser required", bh.handle("CHECKB\t0\t\tSELECT\tdb1\tt1\t\t\t\ta"));
        eq("batch unmapped privilege => all D", "BATCH\tDD", bh.handle("CHECKB\t0\tclickhouse\tROLE ADMIN\tdb1\tt1\t\t\t\ta\tb"));
        eq("batch no database => all D", "BATCH\tD", bh.handle("CHECKB\t0\tclickhouse\tSELECT\t\tt1\t\t\t\ta"));
        eq("batch implicit system table", "BATCH\tAA", bh.handle("CHECKB\t0\tnobody\tSELECT\tsystem\ttables\t\t\t\tname\tdatabase"));
        eq("batch backend exception => D", "BATCH\tDD", bh.handle("CHECKB\t0\tboom\tSELECT\tdb1\tt1\t\t\t\ta\tb"));
        bf.ips.clear();
        bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t10.0.0.9\ta\tb");
        eq("batch clientIp passed per column", Arrays.asList("10.0.0.9", "10.0.0.9"), bf.ips);
        bf.calls.clear();
        bh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\tg1,g2\t\t\ta");
        eq("batch groups passed", true, bf.calls.get(0).contains("g1") && bf.calls.get(0).contains("g2"));
        eq("old CHECK still works next to batch", "ALLOW", bh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\ta"));
    }

    /** Policy version suffix in responses (for the client decision cache). */
    @Test
    public void testPolicyVersionSuffix() throws Exception {
        final String[] version = {"7.-1.2.0"};
        final Runnable[] onDecide = {null};
        Fake vf = new Fake() {
            @Override public boolean isAllowed(String user, Set<String> groups, String a, Map<String, String> res, String clientIp) {
                if (onDecide[0] != null) onDecide[0].run();
                return super.isAllowed(user, groups, a, res, clientIp);
            }
            @Override public String getPolicyVersion() { return version[0]; }
        };
        RequestHandler vh = new RequestHandler(vf);
        eq("CHECK without V: unchanged", "ALLOW", vh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc\t\t\t10.0.0.1"));
        eq("CHECK V: allow + version", "ALLOW\tv=7.-1.2.0", vh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc\t\t\t10.0.0.1\tV"));
        eq("CHECK V: deny + version", "DENY\tdenied by Ranger: select\tv=7.-1.2.0", vh.handle("CHECK\tnobody\tSELECT\tdb1\tt1\tc\t\t\t\tV"));
        eq("CHECK V: exception => plain deny, no version", "DENY\tinternal error", vh.handle("CHECK\tboom\tSELECT\tdb1\tt1\tc\t\t\t\tV"));
        eq("CHECKB: version appended", "BATCH\tAA\t7.-1.2.0", vh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\tb"));
        eq("CHECKB: failing column => no version", "BATCH\tDD", vh.handle("CHECKB\t0\tboom\tSELECT\tdb1\tt1\t\t\t\ta\tb"));
        onDecide[0] = () -> version[0] = "8.-1.2.0";   // a policy refresh lands while the decision is computed
        eq("CHECK V: version changed mid-decision => no version", "ALLOW", vh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc\t\t\t\tV"));
        version[0] = "8.-1.2.0";
        onDecide[0] = () -> version[0] = "9.-1.2.0";
        eq("CHECKB: version changed mid-decision => no version", "BATCH\tA", vh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta"));
        onDecide[0] = null;
        version[0] = null;
        eq("unknown version => no version", "ALLOW", vh.handle("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc\t\t\t\tV"));
        eq("unknown version => CHECKB plain", "BATCH\tA", vh.handle("CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta"));
    }

    /** Server over a real socket: PING, CRLF, allow and deny. */
    @Test
    public void testSocketRoundTrip() throws Exception {
        try (IpcServer srv = new IpcServer(h, "127.0.0.1", 0, 4, 2000)) {
            srv.start();
            try (Socket s = new Socket("127.0.0.1", srv.getPort())) {
                OutputStream out = s.getOutputStream();
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                out.write("PING\nCHECK\tclickhouse\tSELECT\tdb1\tt1\t\r\nCHECK\tclickhouse\tDROP\tdb1\tsecret\t\n".getBytes(StandardCharsets.UTF_8));
                out.flush();
                eq("socket PING", "PONG", in.readLine());
                eq("socket CRLF allow", "ALLOW", in.readLine());
                eq("socket deny", "DENY\tdenied by Ranger: drop", in.readLine());
            }
        }
    }

    /** Many requests on persistent connections from several clients at once. */
    @Test
    public void testSocketConcurrentPersistentConnections() throws Exception {
        try (IpcServer srv = new IpcServer(h, "127.0.0.1", 0, 4, 2000)) {
            srv.start();
            final int clients = 8, rounds = 60;
            final java.util.concurrent.atomic.AtomicInteger wrong = new java.util.concurrent.atomic.AtomicInteger();
            Thread[] ts = new Thread[clients];
            for (int i = 0; i < clients; i++) {
                ts[i] = new Thread(() -> {
                    try (Socket s = new Socket("127.0.0.1", srv.getPort())) {
                        OutputStream out = s.getOutputStream();
                        BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream(), StandardCharsets.UTF_8));
                        for (int r = 0; r < rounds; r++) {
                            out.write(("CHECK\tclickhouse\tSELECT\tdb1\tt1\tc\n"
                                + "CHECK\tclickhouse\tDROP TABLE\tdb1\tsecret\t\n"
                                + "CHECKB\t0\tclickhouse\tSELECT\tdb1\tt1\t\t\t\ta\tb\n").getBytes(StandardCharsets.UTF_8));
                            out.flush();
                            if (!"ALLOW".equals(in.readLine())) wrong.incrementAndGet();
                            if (!"DENY\tdenied by Ranger: drop".equals(in.readLine())) wrong.incrementAndGet();
                            if (!"BATCH\tAA".equals(in.readLine())) wrong.incrementAndGet();
                        }
                    } catch (IOException e) {
                        wrong.incrementAndGet();
                    }
                });
                ts[i].start();
            }
            for (Thread t : ts) t.join();
            eq("concurrent persistent connections: every answer matches its request", 0, wrong.get());
        }
    }

    /** An oversize line drops the connection, never an ALLOW. */
    @Test
    public void testSocketOversizeLineIsDropped() throws Exception {
        try (IpcServer srv = new IpcServer(h, "127.0.0.1", 0, 4, 2000)) {
            srv.start();
            try (Socket s = new Socket("127.0.0.1", srv.getPort())) {
                OutputStream out = s.getOutputStream();
                byte[] big = new byte[IpcServer.MAX_LINE_BYTES + 10];
                Arrays.fill(big, (byte) 'a');
                try { out.write(big); out.write('\n'); out.flush(); } catch (IOException ignored) { }
                BufferedReader in = new BufferedReader(new InputStreamReader(s.getInputStream()));
                String r;
                try { r = in.readLine(); } catch (IOException e) { r = null; }
                eq("oversize line => closed, no ALLOW", null, r);
            }
        }
    }

    /** The idle timeout closes the connection. */
    @Test
    public void testSocketIdleTimeoutClosesConnection() throws Exception {
        try (IpcServer srv = new IpcServer(h, "127.0.0.1", 0, 4, 2000)) {
            srv.start();
            try (Socket s = new Socket("127.0.0.1", srv.getPort())) {
                s.setSoTimeout(5000);
                long t0 = System.currentTimeMillis();
                int r;
                try { r = s.getInputStream().read(); } catch (IOException e) { r = -2; }
                long dt = System.currentTimeMillis() - t0;
                eq("idle timeout closes connection", true, r == -1 && dt >= 1500 && dt < 4500);
            }
        }
    }
}

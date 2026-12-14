package com.acceldata.clickhouse.ranger;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Wire protocol logic, independent of sockets (so it can be tested without a network).
 *
 * One request per line, fields separated by TAB:
 *   CHECK \t user \t privileges \t database \t table \t column [\t groups [\t parameter [\t clientIp [\t V]]]]
 *   CHECKB \t stopOnDeny \t user \t privileges \t database \t table \t groups \t parameter \t clientIp \t col1 [\t col2 ...]
 *   PING
 *   REFRESH
 *
 *   CHECKB (batch): same semantics as one CHECK per column, in a single round trip. All fields before the columns are
 *   fixed-position (empty = missing); every following field is one column name (at least one, none may be empty).
 *   stopOnDeny : "1" = stop evaluating at the first denied column (later columns are reported D without being
 *                evaluated, so Ranger does not audit them); "0" = evaluate every column.
 *   The response is "BATCH \t <one char per column, in request order> [\t <version>]", A = allowed, D = denied.
 *   A malformed batch is answered with a plain "DENY \t reason" line (= everything denied).
 *   An agent that does not know CHECKB answers "DENY \t unknown command"; the client then falls back to CHECK.
 *
 *   privileges : comma-separated ClickHouse privilege names, e.g. "SELECT" or "ALTER UPDATE,ALTER DELETE"
 *   database/table/column : empty = not specified
 *   groups     : optional comma-separated group names (empty/missing = let the agent resolve)
 *   parameter  : optional object name for parameterized privileges (table engine, named collection)
 *   clientIp   : optional IP of the original client, no port/brackets (audit only); empty/missing = unknown.
 *                Trailing fields keep a fixed position, so an unknown value is sent empty, never dropped.
 *   V          : optional literal "V" = the client wants the policy version in the response (it caches decisions).
 *                An agent that does not know the field ignores it and answers without a version.
 *
 * One response line:
 *   ALLOW [\t v=<version>]
 *   DENY \t reason [\t v=<version>]
 *   PONG | OK
 *
 *   <version> (see AccessChecker.getPolicyVersion) is the version the decision was made under. It is only appended when
 *   requested (CHECK ... V; CHECKB always) and only if the version did not change while the decision was computed
 *   and is known; otherwise it is left out and the client must not cache that decision.
 *
 * Fail-closed: any malformed request, unmapped privilege or internal error is a DENY.
 * With several privileges, ALL of them must be allowed.
 */
public final class RequestHandler {
    private static final Logger LOG = Logger.getLogger(RequestHandler.class.getName());
    private static final boolean LOG_DECISIONS =
        Boolean.parseBoolean(System.getProperty("agent.log.decisions", "false"));

    private final AccessChecker checker;

    public RequestHandler(AccessChecker checker) {
        this.checker = checker;
    }

    public String handle(String line) {
        try {
            if (line == null || line.isEmpty()) return deny("empty request");
            String[] f = line.split("\t", -1);
            LatencyStats.command(f[0]);
            switch (f[0]) {
                case "PING":
                    LatencyStats.parsed(null, null, 0);
                    return "PONG";
                case "REFRESH":
                    checker.refreshPolicies();
                    return "OK";
                case "CHECK":
                    return check(f);
                case "CHECKB":
                    return checkBatch(f);
                default:
                    return deny("unknown command");
            }
        } catch (Throwable t) {   // never let an error turn into an allow
            LOG.log(Level.WARNING, "request failed, denying", t);
            return deny("internal error");
        }
    }

    private String check(String[] f) {
        if (f.length < 6) return deny("bad request: expected 6 fields");
        String user = f[1].trim();
        String privileges = f[2];
        String database = emptyToNull(f[3]);
        String table = emptyToNull(f[4]);
        String column = emptyToNull(f[5]);
        Set<String> groups = f.length > 6 ? parseGroups(f[6]) : null;
        String parameter = f.length > 7 ? emptyToNull(f[7]) : null;
        String clientIp = f.length > 8 ? emptyToNull(f[8].trim()) : null;

        boolean wantVersion = f.length > 9 && f[9].equals("V");
        LatencyStats.parsed(database, table, 1);

        if (user.isEmpty()) return deny("user required");
        if (table == null && column != null) return deny("column given without table");

        String before = wantVersion ? policyVersion() : null;
        String result = evaluate(user, privileges, database, table, column, groups, parameter, clientIp);
        return withVersion(result, before);
    }

    /** Appends "\tv=<version>" if the version is known and did not change during the decision. */
    private String withVersion(String result, String versionBefore) {
        if (versionBefore == null || !versionBefore.equals(policyVersion())) return result;
        return result + "\tv=" + versionBefore;
    }

    /** CHECKB: one decision per column. Deny always wins: anything but an explicit allow is D. */
    private String checkBatch(String[] f) {
        // CHECKB stopOnDeny user privileges database table groups parameter clientIp col1...
        if (f.length < 10) return deny("bad request: expected 10 or more fields");
        boolean stopOnDeny = f[1].equals("1");
        String user = f[2].trim();
        String privileges = f[3];
        String database = emptyToNull(f[4]);
        String table = emptyToNull(f[5]);
        Set<String> groups = parseGroups(f[6]);
        String parameter = emptyToNull(f[7]);
        String clientIp = emptyToNull(f[8].trim());
        LatencyStats.parsed(database, table, f.length - 9);

        if (user.isEmpty()) return deny("user required");
        if (table == null) return deny("table required for a column batch");

        String versionBefore = policyVersion();   // read BEFORE deciding: a refresh in between voids the version
        StringBuilder out = new StringBuilder("BATCH\t");
        boolean denied = false;
        boolean failed = false;
        for (int i = 9; i < f.length; i++) {
            char r = 'D';
            if (!(stopOnDeny && denied) && !f[i].isEmpty()) {
                try {
                    if ("ALLOW".equals(evaluate(user, privileges, database, table, f[i], groups, parameter, clientIp))) r = 'A';
                } catch (Throwable t) {   // a failing column is a denied column, never an allow
                    failed = true;        // ...and a transient error: no version, so the client does not cache it
                    LOG.log(Level.WARNING, "batch column failed, denying", t);
                }
            }
            if (r == 'D') denied = true;
            out.append(r);
        }
        if (!failed && versionBefore != null && versionBefore.equals(policyVersion()))
            out.append('\t').append(versionBefore);
        return out.toString();
    }

    /** Decision for one (privileges, resource): "ALLOW" or a "DENY\treason" line. All privileges must be allowed. */
    private String evaluate(String user, String privileges, String database, String table, String column,
                            Set<String> groups, String parameter, String clientIp) {
        long mt = LatencyStats.now();
        List<String> accessTypes = PrivilegeMapper.mapAll(privileges);
        LatencyStats.since(LatencyStats.MAPPING, mt);
        if (accessTypes == null) {
            decision(user, privileges, database, table, column, "DENY(unmapped)");
            return deny("privilege not supported: " + privileges);
        }
        mt = LatencyStats.now();
        String[] names = privileges.split(",", -1);
        LatencyStats.since(LatencyStats.MAPPING, mt);
        boolean allImplicit = true;
        for (int i = 0; i < accessTypes.size(); i++) {
            String accessType = accessTypes.get(i);
            mt = LatencyStats.now();
            boolean implicit = PrivilegeMapper.isImplicitSelect(names[i], database, table);
            LatencyStats.since(LatencyStats.MAPPING, mt);
            if (implicit) continue;   // natively granted to everyone
            allImplicit = false;
            mt = LatencyStats.now();
            Map<String, String> resource = PrivilegeMapper.buildResource(names[i], database, table, column, parameter);
            LatencyStats.since(LatencyStats.MAPPING, mt);
            if (resource == null) {
                decision(user, privileges, database, table, column, "DENY(no database)");
                return deny("privilege requires a database or table: " + names[i].trim());
            }
            if (!checker.isAllowed(user, groups, accessType, resource, clientIp)) {
                decision(user, privileges, database, table, column, "DENY(" + accessType + " " + resource + ")");
                return deny("denied by Ranger: " + accessType);
            }
        }
        decision(user, privileges, database, table, column, allImplicit ? "ALLOW(implicit)" : "ALLOW");
        return "ALLOW";
    }

    /** checker.getPolicyVersion(), timed when -Dagent.timing=true (see LatencyStats). */
    private String policyVersion() {
        long t = LatencyStats.now();
        String v = checker.getPolicyVersion();
        LatencyStats.since(LatencyStats.VERSION, t);
        return v;
    }

    private static Set<String> parseGroups(String s) {
        if (s == null || s.trim().isEmpty()) return null;
        Set<String> out = new HashSet<>();
        for (String g : Arrays.asList(s.split(","))) {
            if (!g.trim().isEmpty()) out.add(g.trim());
        }
        return out.isEmpty() ? null : out;
    }

    private static String emptyToNull(String s) {
        return (s == null || s.isEmpty()) ? null : s;
    }

    private static String deny(String reason) {
        return "DENY\t" + reason.replace('\t', ' ').replace('\n', ' ');
    }

    private static void decision(String user, String priv, String db, String table, String column, String result) {
        if (!LOG_DECISIONS) return;
        LOG.info("CHECK user=" + user + " priv=[" + priv + "] resource=" + db
            + (table != null ? "." + table : "") + (column != null ? "." + column : "") + " -> " + result);
    }
}

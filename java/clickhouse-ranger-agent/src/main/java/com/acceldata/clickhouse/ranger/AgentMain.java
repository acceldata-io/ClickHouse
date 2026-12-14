package com.acceldata.clickhouse.ranger;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.security.auth.login.AppConfigurationEntry;

import org.apache.hadoop.conf.Configuration;
import org.apache.hadoop.security.UserGroupInformation;

/**
 * ClickHouse Ranger agent: hosts the official Ranger plugin and answers authorization
 * requests from ClickHouse over a local TCP socket (see RequestHandler for the protocol).
 *
 * Usage:
 *   java [-Dagent.port=9092] [-Dagent.host=127.0.0.1]
 *        [-Dagent.principal=... -Dagent.keytab=...]          (Kerberos login from keytab; else ticket cache)
 *        -cp conf:target/clickhouse-ranger-agent-0.1.0-SNAPSHOT.jar \
 *        com.acceldata.clickhouse.ranger.AgentMain [--supervised | --daemon]
 *
 *   --supervised : run until parent dies (stdin closes) or killed. Used by ClickHouse for fail-stop.
 *   --daemon     : no console, run until killed (use with nohup).
 *   default      : also reads debug commands from stdin:
 *       check <user> <rangerAccessType> <db> [table] [column]   (bypasses the privilege mapper)
 *       refresh | quit
 */
public class AgentMain {
    public static void main(String[] args) throws Exception {
        // Print version info
        printVersionInfo();

        boolean supervised = Arrays.asList(args).contains("--supervised");
        boolean daemon = Arrays.asList(args).contains("--daemon");

        if (LatencyStats.ENABLED) {
            System.err.println("Agent timing enabled (-Dagent.timing=true): a latency summary is printed every "
                + LatencyStats.REPORT_EVERY + " requests");
        }

        // 1) Read agent configuration from system properties (passed by C++ supervisor)
        String host = System.getProperty("agent.host", "127.0.0.1");
        int port = Integer.getInteger("agent.port", 9092);
        String principal = System.getProperty("agent.principal");
        String keytab = System.getProperty("agent.keytab");

        // Log effective configuration (not secrets)
        System.out.println("Agent config: host=" + host + " port=" + port
            + (principal != null ? " principal=" + principal : "")
            + (keytab != null ? " keytab=<set>" : ""));

        // 2) Configure Hadoop security BEFORE any Ranger/Hadoop object is created,
        //    otherwise the login user can get cached as SIMPLE.
        loginIfKerberos(principal, keytab);

        //    Ranger's Solr audit reads a JAAS "Client" section from the JVM-wide
        //    login configuration. This agent is a standalone JVM, so provide it here (before authorizer.init()).
        registerJaasClientSection(principal, keytab);

        // 3) Ranger plugin
        ClickHouseAuthorizer authorizer = new ClickHouseAuthorizer();
        authorizer.init();

        // 4) IPC server
        int maxConnections = Integer.getInteger("agent.maxConnections", 64);
        int idleTimeoutMs = Integer.getInteger("agent.idleTimeoutMs", 300_000);
        IpcServer server = new IpcServer(new RequestHandler(authorizer), host, port, maxConnections, idleTimeoutMs);
        server.start();
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            server.close();
            authorizer.cleanup();
        }));
        System.out.println("READY ipc=" + host + ":" + server.getPort()
            + (supervised ? " (supervised)" : daemon ? " (daemon)" : " (console: check <user> <accessType> <db> [table] [column] | refresh | quit)"));

        if (supervised) {
            // Monitor stdin: when it closes (EOF), parent (ClickHouse) died → exit immediately.
            // This prevents orphan processes when ClickHouse crashes.
            Thread stdinMonitor = new Thread(() -> {
                try {
                    System.in.read();  // Block until EOF
                    // stdin closed = parent died!
                    System.err.println("Parent process died (stdin closed), shutting down...");
                    System.exit(0);
                } catch (IOException e) {
                    System.err.println("stdin monitoring failed: " + e + ", shutting down...");
                    System.exit(0);
                }
            }, "stdin-monitor");
            stdinMonitor.setDaemon(true);
            stdinMonitor.start();
            new CountDownLatch(1).await();   // run until killed or stdin closes
            return;
        }

        if (daemon) {
            new CountDownLatch(1).await();   // run until killed
            return;
        }
        consoleLoop(authorizer);
    }

    private static void consoleLoop(ClickHouseAuthorizer authorizer) throws IOException {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = in.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty()) continue;
            String[] t = line.split("\\s+");
            try {
                switch (t[0]) {
                    case "check": {
                        String user = t[1], access = t[2], db = t[3];
                        String table = t.length > 4 ? t[4] : null;
                        String column = t.length > 5 ? t[5] : null;
                        java.util.Map<String, String> res = new java.util.LinkedHashMap<>();
                        res.put(PrivilegeMapper.RES_DATABASE, db);
                        if (table != null) res.put(PrivilegeMapper.RES_TABLE, table);
                        if (column != null) res.put(PrivilegeMapper.RES_COLUMN, column);
                        boolean ok = authorizer.isAllowed(user, null, access, res, null);
                        System.out.println(ok ? "ALLOW" : "DENY");
                        break;
                    }
                    case "refresh":
                        authorizer.refreshPolicies();
                        System.out.println("REFRESHED");
                        break;
                    case "quit":
                        return;
                    default:
                        System.out.println("ERROR unknown command: " + t[0]);
                }
            } catch (Exception e) {
                System.out.println("DENY (error: " + e + ")");   // any error is a deny
            }
        }
    }

    /**
     * Register a JVM-wide JAAS "Client" section (Krb5LoginModule with the agent keytab/principal) so that
     * ZooKeeper client SASL used by Ranger's Solr audit can authenticate. Only when Kerberos is enabled and
     * both principal and keytab are set. An existing "Client" section is kept; other sections are delegated
     * to the existing configuration.
     */
    private static void registerJaasClientSection(String principal, String keytab) {
        if (principal == null || principal.isEmpty() || keytab == null || keytab.isEmpty()
                || !UserGroupInformation.isSecurityEnabled()) {
            return;
        }

        javax.security.auth.login.Configuration existing = null;
        try {
            existing = javax.security.auth.login.Configuration.getConfiguration();
        } catch (Exception e) {
            existing = null;
        }

        if (existing != null && existing.getAppConfigurationEntry("Client") != null) {
            System.out.println("INFO: JAAS 'Client' section already defined; keeping it");
            return;
        }

        final javax.security.auth.login.Configuration base = existing;
        Map<String, String> options = new HashMap<>();
        options.put("useKeyTab", "true");
        options.put("storeKey", "true");
        options.put("useTicketCache", "false");
        options.put("keyTab", keytab);
        options.put("principal", principal);
        final AppConfigurationEntry[] clientEntry = new AppConfigurationEntry[] {
            new AppConfigurationEntry("com.sun.security.auth.module.Krb5LoginModule",
                AppConfigurationEntry.LoginModuleControlFlag.REQUIRED, options)
        };

        javax.security.auth.login.Configuration.setConfiguration(new javax.security.auth.login.Configuration() {
            @Override
            public AppConfigurationEntry[] getAppConfigurationEntry(String name) {
                if ("Client".equals(name)) {
                    return clientEntry;
                }
                return base == null ? null : base.getAppConfigurationEntry(name);
            }

            @Override
            public void refresh() {
                if (base != null) {
                    base.refresh();
                }
            }
        });
        System.out.println("INFO: Registered JAAS 'Client' section (Krb5LoginModule, agent keytab) for ZooKeeper/Solr audit");
    }

    /**
     * Configure Hadoop security and login if Kerberos credentials are provided.
     * If principal is set, enables Kerberos programmatically (doesn't depend on core-site.xml).
     * FAILS FAST if credentials are invalid to avoid running with stale policies.
     */
    private static void loginIfKerberos(String principal, String keytab) throws IOException {
        Configuration hconf = new Configuration();   // loads core-site.xml from the classpath

        // If principal is provided, enable Kerberos programmatically
        boolean useKeytab = principal != null && keytab != null;
        if (principal != null) {
            hconf.set("hadoop.security.authentication", "kerberos");
        }

        UserGroupInformation.setConfiguration(hconf);

        if (!UserGroupInformation.isSecurityEnabled()) {
            System.out.println("Hadoop security: SIMPLE (Kerberos not enabled)");
            return;
        }

        if (useKeytab) {
            UserGroupInformation.loginUserFromKeytab(principal, keytab);
        }

        UserGroupInformation ugi = UserGroupInformation.getLoginUser();
        if (!ugi.hasKerberosCredentials()) {
            System.err.println("FATAL: Kerberos is enabled but login failed (auth: "
                + ugi.getAuthenticationMethod() + "). Pass agent.principal and agent.keytab, or run kinit.");
            System.exit(1);
        }

        System.out.println("Kerberos login OK as " + ugi.getUserName()
            + (useKeytab ? " (keytab)" : " (ticket cache)"));

        if (useKeytab) {
            // Keytab TGTs expire; re-login when needed.
            ScheduledExecutorService relogin = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "kerberos-relogin");
                t.setDaemon(true);
                return t;
            });
            relogin.scheduleWithFixedDelay(() -> {
                try {
                    UserGroupInformation.getLoginUser().checkTGTAndReloginFromKeytab();
                } catch (IOException e) {
                    System.err.println("WARN: Kerberos re-login failed: " + e);
                }
            }, 10, 10, TimeUnit.MINUTES);
        }
    }

    private static void printVersionInfo() {
        try (java.io.InputStream is = AgentMain.class.getResourceAsStream("/version.properties")) {
            if (is != null) {
                java.util.Properties props = new java.util.Properties();
                props.load(is);
                String ver = props.getProperty("odp.version");
                if (ver != null) {
                    System.out.println("ClickHouse Ranger Agent " + ver);
                    return;
                }
            }
        } catch (Exception e) {}
        System.out.println("ClickHouse Ranger Agent (dev)");
    }
}

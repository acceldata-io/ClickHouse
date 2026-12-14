package com.acceldata.clickhouse.ranger;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.apache.hadoop.security.UserGroupInformation;
import org.apache.ranger.plugin.audit.RangerDefaultAuditHandler;
import org.apache.ranger.plugin.policyengine.RangerAccessRequestImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResourceImpl;
import org.apache.ranger.plugin.policyengine.RangerAccessResult;
import org.apache.ranger.plugin.service.RangerBasePlugin;

/**
 * Thin wrapper around the official Ranger plugin (RangerBasePlugin).
 * Same pattern as Kudu's RangerKuduAuthorizer. Only stable public Ranger APIs are used,
 * so the same code can be built against Ranger 2.5.0 and 2.9.0 (change ranger.version).
 */
public class ClickHouseAuthorizer implements AccessChecker {
    // Must match the service definition name registered in Ranger Admin.
    static final String SERVICE_TYPE = "clickhouse";
    static final String APP_ID = "clickhouse";

    private final RangerBasePlugin plugin = new RangerBasePlugin(SERVICE_TYPE, APP_ID);

    /** Loads ranger-clickhouse-security.xml / ranger-clickhouse-audit.xml from the classpath and starts policy polling. */
    public void init() {
        // Same order as Kudu's RangerKuduAuthorizer: set the audit handler, then init.
        plugin.setResultProcessor(LatencyStats.ENABLED ? new TimedAuditHandler() : new RangerDefaultAuditHandler());
        plugin.init();
    }

    /** Force a policy download now (useful in tests instead of waiting for the poll interval). */
    @Override
    public void refreshPolicies() {
        plugin.refreshPoliciesAndTags();
    }

    @Override
    public String getPolicyVersion() {
        return plugin.getPoliciesVersion() + "." + plugin.getTagsVersion() + "."
            + plugin.getRolesVersion() + "." + plugin.getUserStoreVersion();
    }

    public void cleanup() {
        plugin.cleanup();
    }

    /**
     * @param accessType Ranger access type (select, insert, ..., source, cluster, serviceadmin)
     * @param resource   resource name -> value as in the service def (database/table/column, storage-type,
     *                   named_collection, table_engine, global); only the given names are set
     * @param groups     explicit groups, or null to resolve through Hadoop UserGroupInformation
     * @param clientIp   original client IP for the audit event (cliIP), or null
     */
    @Override
    public boolean isAllowed(String user, Set<String> groups, String accessType, Map<String, String> resource0, String clientIp) {
        RangerAccessResourceImpl resource = new RangerAccessResourceImpl();
        for (Map.Entry<String, String> e : resource0.entrySet()) {
            if (e.getValue() != null) resource.setValue(e.getKey(), e.getValue());
        }

        long groupsStart = LatencyStats.now();
        Set<String> userGroups = groups != null ? groups : resolveGroups(user);
        LatencyStats.since(LatencyStats.GROUPS, groupsStart);
        RangerAccessRequestImpl request =
            new RangerAccessRequestImpl(resource, accessType, user, userGroups, null);
        if (clientIp != null) request.setClientIPAddress(clientIp);

        long pluginStart = LatencyStats.pluginStart();
        RangerAccessResult result = plugin.isAccessAllowed(request);
        LatencyStats.pluginEnd(pluginStart);
        // No matching policy => result is null or not allowed => deny (fail-closed).
        return result != null && result.getIsAllowed();
    }

    private static Set<String> resolveGroups(String user) {
        try {
            String[] names = UserGroupInformation.createRemoteUser(user).getGroupNames();
            return new HashSet<>(java.util.Arrays.asList(names));
        } catch (Exception e) {
            // Group lookup failure must not allow access; user-only policies still work.
            return Collections.emptySet();
        }
    }
}

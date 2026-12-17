package com.acceldata.clickhouse.ranger;

import java.util.Map;
import java.util.Set;

/**
 * What the IPC layer needs from the authorization backend.
 * ClickHouseAuthorizer (Ranger) is the real implementation; tests use a fake one.
 */
public interface AccessChecker {
    /**
     * @param accessType Ranger access type (select, insert, update, delete, alter, create, drop, show)
     * @param resource   Ranger resource name -> value, e.g. {database=db1, table=t1} or {global=*}
     * @param groups     explicit groups, or null to let the implementation resolve them
     * @param clientIp   IP address of the original client (audit only), or null if unknown
     * @return true only if Ranger explicitly allows; everything else is false (fail-closed)
     */
    boolean isAllowed(String user, Set<String> groups, String accessType, Map<String, String> resource, String clientIp);

    /**
     * Opaque version of everything a decision depends on (policies, tags, roles, user store), as
     * dot-separated decimal numbers that only grow, e.g. "12.-1.3.0". null = unknown: the client then
     * must not cache decisions. Used by the ClickHouse client to invalidate its decision cache.
     */
    default String getPolicyVersion() {
        return null;
    }

    /** Force a policy download now. */
    void refreshPolicies();
}

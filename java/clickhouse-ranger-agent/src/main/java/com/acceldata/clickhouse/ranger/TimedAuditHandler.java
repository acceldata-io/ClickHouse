package com.acceldata.clickhouse.ranger;

import org.apache.ranger.audit.model.AuthzAuditEvent;
import org.apache.ranger.plugin.audit.RangerDefaultAuditHandler;
import org.apache.ranger.plugin.policyengine.RangerAccessResult;

/**
 * TEMPORARY, only used with -Dagent.timing=true (see LatencyStats). The stock RangerDefaultAuditHandler.processResult()
 * is "event = getAuthzEvents(result); logAuthzAudit(event);", so overriding these two and calling super around a timer
 * measures event creation and the hand-off to the audit queue without changing what is audited.
 */
final class TimedAuditHandler extends RangerDefaultAuditHandler {
    @Override
    public AuthzAuditEvent getAuthzEvents(RangerAccessResult result) {
        long t = LatencyStats.now();
        try {
            return super.getAuthzEvents(result);
        } finally {
            LatencyStats.since(LatencyStats.AUDIT_CREATE, t);
        }
    }

    @Override
    public void logAuthzAudit(AuthzAuditEvent auditEvent) {
        long t = LatencyStats.now();
        try {
            super.logAuthzAudit(auditEvent);
        } finally {
            LatencyStats.since(LatencyStats.AUDIT_PUT, t);
        }
    }
}

#pragma once

#include <memory>
#include <vector>
#include <mutex>
#include <atomic>
#include <condition_variable>
#include <Access/RangerDecisionCache.h>
#include <Poco/Net/StreamSocket.h>
#include <Poco/Net/SocketAddress.h>
#include <base/types.h>

namespace DB
{

/// Client for communicating with the Ranger authorization agent over TCP.
/// Thread-safe. Keeps a small pool of persistent connections (one request in flight per connection, no lock is held
/// while connecting, sending or receiving) and reconnects on failure.
/// Fail-closed: any error (timeout, disconnect, malformed response) => deny.
class RangerClient
{
public:
    struct Config
    {
        String host = "127.0.0.1";
        UInt16 port = 9092;
        UInt32 connect_timeout_ms = 2000;
        UInt32 send_timeout_ms = 2000;
        UInt32 receive_timeout_ms = 2000;
        UInt32 max_connections = 32;

        /// Decision cache, see RangerDecisionCache for the staleness trade-off. Off by default.
        bool decision_cache_enabled = false;
        UInt32 decision_cache_ttl_ms = 5000;   /// clamped to 30000
        size_t decision_cache_max_entries = 10000;
    };

    explicit RangerClient(const Config & config_);
    ~RangerClient();

    /// Check access for a user. Returns true (allow) or false (deny).
    /// privileges: comma-separated ClickHouse privilege names (e.g., "SELECT,INSERT")
    /// database/table/column: empty string if not specified (global-level checks have all three empty)
    /// parameter: object name for parameterized privileges (TABLE ENGINE ON <engine>, NAMED COLLECTION ON <nc>)
    /// client_ip: IP address of the (original) client, without port/brackets; empty if unknown. Sent as the last,
    ///            optional field of the CHECK line and used only for the Ranger audit event (cliIP).
    /// reason_out: filled with denial reason from agent if denied (optional)
    /// Thread-safe. Fail-closed: on error, returns false and fills reason_out.
    bool checkAccess(
        const String & user,
        const String & privileges,
        const String & database,
        const String & table,
        const String & column,
        String * reason_out = nullptr,
        const String & parameter = {},
        const String & client_ip = {});

    /// Batch variant of checkAccess() for one (user, privileges, database, table) and many columns: one IPC round trip
    /// instead of one per column. allowed_out gets one entry per input column (1 = allowed, 0 = denied), in order.
    /// Exactly the same decisions as calling checkAccess() per column; any error, timeout, malformed answer, empty or
    /// invalid column name yields 0 for the affected columns (fail-closed). Never throws.
    /// stop_on_deny: the agent stops at the first denied column and reports the rest as 0 without evaluating them
    ///               (so Ranger does not audit them). Use it only when the caller needs "all columns allowed".
    /// Falls back to one checkAccess() per column if the agent does not know the batch request (older agent).
    void checkAccessBatch(
        const String & user,
        const String & privileges,
        const String & database,
        const String & table,
        const std::vector<String> & columns,
        std::vector<UInt8> & allowed_out,
        bool stop_on_deny = false,
        const String & parameter = {},
        const String & client_ip = {});

    /// Ping the agent. Returns true if agent responds with PONG, false otherwise.
    bool ping();

    /// Returns true if the client is ready (READY was received from supervisor).
    /// Before READY, all checkAccess() calls return false (deny).
    bool isReady() const { return ready.load(std::memory_order_acquire); }

    /// Back to the not-ready state: every check is denied again (fail-closed). Called by RangerAgentSupervisor when
    void markNotReady() { ready.store(false, std::memory_order_release); }

    /// Mark as ready and set port (called by RangerAgentSupervisor after READY).
    void setReady(UInt16 port_)
    {
        std::lock_guard lock(mutex);
        config.port = port_;
        dropIdleConnectionsLocked();   // they belong to a previous agent instance, if any
        decision_cache.reset();        // ...and so do its policy version and cached decisions
        ready.store(true, std::memory_order_release);
    }

private:
    Config config;
    RangerDecisionCache decision_cache;

    /// Protects only `config`, `idle_connections` and `open_connections`. Never held during network I/O.
    mutable std::mutex mutex;
    std::condition_variable connection_released;
    std::vector<std::unique_ptr<Poco::Net::StreamSocket>> idle_connections;
    size_t open_connections = 0;   /// idle + in use (+ being established)

    std::atomic<bool> ready{false};
    /// Cleared once if the agent answers "unknown command" to a batch request; then batches are sent as single checks.
    std::atomic<bool> batch_supported{true};

    enum class IoResult
    {
        Ok,
        Timeout,   /// send/receive timed out: the connection state is unknown and it must be discarded
        Closed,    /// peer closed or reset the connection (e.g. a pooled connection the agent closed when idle)
        Error,     /// anything else, including a protocol violation (extra bytes after the response line)
    };

    /// Takes an idle connection or opens a new one (without holding the lock). nullptr on failure or when no slot
    /// frees up within receive_timeout_ms. `reused` tells whether the connection came from the pool.
    std::unique_ptr<Poco::Net::StreamSocket> acquireConnection(bool & reused);
    /// Returns a connection that completed a request/response exchange cleanly to the pool.
    void releaseConnection(std::unique_ptr<Poco::Net::StreamSocket> connection);
    /// Closes a connection (after any error: it must never be reused, a late reply would be read as the next answer).
    void discardConnection(std::unique_ptr<Poco::Net::StreamSocket> connection);
    void dropIdleConnectionsLocked();

    static IoResult exchange(Poco::Net::StreamSocket & connection, const String & request, String & response_out);

    /// Send a request line and receive a response line on a pooled connection.
    /// A stale pooled connection (closed by the agent) is retried once on a fresh connection; timeouts are never
    /// retried. Returns true if successful (response in response_out), false on error (caller must deny).
    bool sendRequestImpl(const String & request, String & response_out);

    /// Sanitize a field: reject if contains tab or newline (injection risk).
    /// Throws if invalid.
    static void sanitizeField(const String & field, const String & field_name);

    /// Log at trace/debug level.
    static void logRequest(const String & request, const String & response, bool allowed);
};

}

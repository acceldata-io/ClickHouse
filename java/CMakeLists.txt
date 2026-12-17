# ClickHouse Java Components
#
# Ranger agent jar build (Maven-based).
# Requires: mvn, JDK 11+
# The jar is part of the ClickHouse distribution; whether Ranger is used
# at runtime is controlled by config.xml (ranger.enabled=true/false).

find_program(MVN_EXECUTABLE mvn)

if(MVN_EXECUTABLE)
    set(JAVA_AGENT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/clickhouse-ranger-agent")
    set(RANGER_AGENT_JAR "${JAVA_AGENT_DIR}/target/clickhouse-ranger-agent.jar")

    # Build the Ranger agent jar (incremental: Maven handles staleness).
    # `mvn package` runs the agent's JUnit tests (surefire, pom.xml) before packaging. A failing test makes mvn exit
    # non-zero, which fails this command and so the ClickHouse build. Do not add -DskipTests here.
    # Output file for dependency tracking
    add_custom_command(
        OUTPUT ${RANGER_AGENT_JAR}
        COMMAND ${MVN_EXECUTABLE} -q package
        WORKING_DIRECTORY "${JAVA_AGENT_DIR}"
        COMMENT "Building Ranger agent"
        DEPENDS ${JAVA_AGENT_DIR}/pom.xml
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/AgentMain.java
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/AccessChecker.java
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/ClickHouseAuthorizer.java
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/IpcServer.java
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/PrivilegeMapper.java
                ${JAVA_AGENT_DIR}/src/main/java/com/acceldata/clickhouse/ranger/RequestHandler.java
                ${JAVA_AGENT_DIR}/src/test/java/com/acceldata/clickhouse/ranger/ProtocolSelfTest.java
    )

    # Create target that clickhouse can depend on
    add_custom_target(ranger-agent-jar ALL DEPENDS ${RANGER_AGENT_JAR})

    message(STATUS "Java: Maven found, ranger-agent-jar will be built with ClickHouse (Ranger ${RANGER_VERSION})")
else()
    message(WARNING "Java: Maven not found - Ranger agent jar will not be built. Install Maven to enable Ranger integration.")
endif()

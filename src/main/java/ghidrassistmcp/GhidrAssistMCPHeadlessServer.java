/*
 * Headless-compatible MCP server launcher.
 * Starts the Jetty MCP server without requiring the GUI plugin infrastructure.
 * Used by GhidrAssistMCPHeadlessScript to provide MCP tools in analyzeHeadless mode.
 */
package ghidrassistmcp;

import java.util.Collections;
import java.util.List;

import ghidra.program.model.listing.Program;
import ghidra.util.Msg;

/**
 * Manages a headless MCP server instance that holds a direct program reference
 * instead of relying on GhidrAssistMCPManager's PluginTool-based program discovery.
 */
public class GhidrAssistMCPHeadlessServer {

    private static GhidrAssistMCPHeadlessServer instance;
    private static final Object lock = new Object();

    private GhidrAssistMCPServer server;
    private HeadlessBackend headlessBackend;
    private volatile boolean finishRequested;
    private volatile boolean running = false;

    private GhidrAssistMCPHeadlessServer() {
    }

    public static GhidrAssistMCPHeadlessServer getInstance() {
        if (instance == null) {
            synchronized (lock) {
                if (instance == null) {
                    instance = new GhidrAssistMCPHeadlessServer();
                }
            }
        }
        return instance;
    }

    /**
     * Start the MCP server with a direct program reference.
     *
     * @param program The current program from the headless script
     * @param host    Host to bind (typically "localhost" or "0.0.0.0")
     * @param port    Port to bind (typically 8080)
     */
    public synchronized void start(Program program, String host, int port) throws Exception {
        start(program, host, port, "default");
    }

    /**
     * Start the MCP server with a named security profile. The agent_lab profile is
     * intended only for a disposable, container-isolated analysis environment.
     */
    public synchronized void start(Program program, String host, int port, String toolProfile) throws Exception {
        start(program, host, port, toolProfile, ghidrassistmcp.tools.MutationPolicy.DEFAULT, ReadBudget.DEFAULT);
    }

    public synchronized void start(Program program, String host, int port, String toolProfile,
            String source, ReadBudget budget) throws Exception {
        if (running) {
            Msg.info(this, "Headless MCP server already running, updating program");
            if (headlessBackend != null) {
                headlessBackend.setProgram(program);
            }
            return;
        }

        Msg.info(this, "Starting headless MCP server on " + host + ":" + port);

        if (!"default".equals(toolProfile) && !"agent_lab".equals(toolProfile)) {
            throw new IllegalArgumentException("Unknown headless MCP tool profile: " + toolProfile);
        }

        // Create a backend wrapper that holds the program directly
        finishRequested = false;
        if (!ghidrassistmcp.tools.MutationPolicy.SOURCES.contains(source))
            throw new IllegalArgumentException("Unsupported source_type: " + source);
        headlessBackend = new HeadlessBackend(program);
        headlessBackend.registerTool(new ghidrassistmcp.tools.SaveProgramTool(null, launcherReadOnly()));
        headlessBackend.setReadBudget(budget);
        headlessBackend.setMutationSource(source);
        if ("agent_lab".equals(toolProfile)) {
            headlessBackend.enableAgentLabTools();
            Msg.info(this, "Enabled sandbox-only agent lab MCP tool profile");
        }

        server = new GhidrAssistMCPServer(host, port, headlessBackend);
        server.start();
        running = true;

        Msg.info(this, "Headless MCP server started successfully with " +
                headlessBackend.getAvailableTools().size() + " tools");
    }

    /**
     * Stop the MCP server.
     */
    public synchronized void stop() {
        if (!running) {
            return;
        }
        try {
            if (server != null) {
                server.stop();
            }
            Msg.info(this, "Headless MCP server stopped");
        } catch (Exception e) {
            Msg.error(this, "Error stopping headless MCP server", e);
        } finally {
            if (headlessBackend != null) {
                headlessBackend.shutdown();
            }
        }
        server = null;
        headlessBackend = null;
        running = false;

        synchronized (lock) {
            instance = null;
        }
    }

    // Ghidra 12.x exposes a public setter but no getter. In -process -readOnly mode
    // the domain file can still claim to be writable. Fail closed if the flag moves.
    private static boolean launcherReadOnly() {
        try {
            var options = ghidra.app.util.headless.HeadlessAnalyzer.getInstance().getOptions();
            var flag = options.getClass().getDeclaredField("readOnly");
            return !flag.trySetAccessible() || flag.getBoolean(options);
        } catch (Exception e) {
            Msg.warn(GhidrAssistMCPHeadlessServer.class, "Cannot verify headless save policy. Save disabled.", e);
            return true;
        }
    }

    public synchronized void enableFinishSession() {
        headlessBackend.registerTool(new ghidrassistmcp.tools.SaveProgramTool(() -> {
            headlessBackend.stopAcceptingOperations();
            finishRequested = true;
        }, launcherReadOnly()));
    }

    public boolean isFinishRequested() { return finishRequested; }

    public boolean isRunning() {
        return running;
    }

    /**
     * Update the program reference (e.g., when processing a new binary).
     */
    public void setProgram(Program program) {
        if (headlessBackend != null) {
            headlessBackend.setProgram(program);
        }
    }

    /**
     * A thin wrapper around GhidrAssistMCPBackend that provides a direct program
     * reference instead of going through GhidrAssistMCPManager.
     */
    private static class HeadlessBackend extends GhidrAssistMCPBackend {

        private volatile Program currentProgram;
        private final Object programConsumer = new Object();

        HeadlessBackend(Program program) {
            super();
            setProgram(program);
        }

        synchronized void setProgram(Program program) {
            Program oldProgram = this.currentProgram;
            if (oldProgram != null) {
                onProgramDeactivated(oldProgram);
                releaseProgram(oldProgram);
            }
            this.currentProgram = program;
            if (program != null) {
                if (!program.isClosed()) {
                    program.addConsumer(programConsumer);
                }
                onProgramActivated(program);
            }
        }

        @Override
        public Program getCurrentProgram() {
            if (currentProgram != null && currentProgram.isClosed()) {
                Msg.warn(this, "Headless current program is closed; clearing program reference");
                currentProgram = null;
            }
            return currentProgram;
        }

        @Override
        public List<Program> getAllOpenPrograms() {
            Program program = getCurrentProgram();
            if (program != null) {
                return Collections.singletonList(program);
            }
            return Collections.emptyList();
        }

        @Override
        public synchronized void shutdown() {
            Program program = currentProgram;
            currentProgram = null;
            if (program != null) {
                onProgramDeactivated(program);
                releaseProgram(program);
            }
            super.shutdown();
        }

        void enableAgentLabTools() {
            setToolEnabled("export_program", true);
            // Importing arbitrary paths can expose process secrets, and scripts can
            // spawn processes. The harness owns artifact import and exposes only
            // argv-safe static CLI tools, so both remain disabled in the lab.
            setToolEnabled("import_file", false);
            setToolEnabled("scripts", false);

            // The harness starts this server with one analyzed program already
            // bound to the backend. UI cursor and project lifecycle operations
            // require CodeBrowser/FrontEnd services and are misleading in this
            // context; list_binaries and the program analysis tools remain fully
            // available against the bound headless program.
            setToolEnabled("open_program", false);
            setToolEnabled("close_program", false);
            setToolEnabled("project_files", false);
            setToolEnabled("get_current_address", false);
            setToolEnabled("get_current_function", false);
        }

        private void releaseProgram(Program program) {
            try {
                if (!program.isClosed() && program.isUsedBy(programConsumer)) {
                    program.release(programConsumer);
                }
            } catch (Exception e) {
                Msg.warn(this, "Failed to release headless program consumer: " + e.getMessage(), e);
            }
        }
    }
}

package ghidrassistmcp.scripts;

import java.nio.file.Files;
import java.nio.file.Path;

import ghidra.app.script.GhidraScript;
import ghidra.util.Msg;
import ghidrassistmcp.GhidrAssistMCPHeadlessServer;

/**
 * Headless GhidraScript that starts the GhidrAssistMCP server.
 * Designed to be run as a -preScript before GhidrAssistHL scripts so that
 * the MCP server is available for tool calls during ReAct analysis.
 *
 * Usage in analyzeHeadless:
 *   -preScript GAMCPStartServerScript.java
 *   -postScript GAHLQueryScript.java ...
 */
public class GAMCPStartServerScript extends GhidraScript {

    @Override
    protected void run() throws Exception {
        if (currentProgram == null) {
            Msg.warn(this, "GAMCPStartServerScript: No program loaded, skipping MCP server start");
            return;
        }

        String host = "localhost";
        int port = 8080;
        boolean waitForClients = false;
        String completionFile = null;
        String toolProfile = "default";
        String source = ghidrassistmcp.tools.MutationPolicy.DEFAULT;
        int bytes = 32768, lines = 300, items = 100;

        // Parse optional arguments: host=... port=... wait=true|false
        String[] args = getScriptArgs();
        if (args != null) {
            for (String arg : args) {
                if (arg.startsWith("host=")) {
                    host = arg.substring(5);
                } else if (arg.startsWith("port=")) {
                    try {
                        port = Integer.parseInt(arg.substring(5));
                    } catch (NumberFormatException e) {
                        Msg.warn(this, "Invalid port argument, using default 8080");
                    }
                } else if (arg.startsWith("wait=")) {
                    waitForClients = Boolean.parseBoolean(arg.substring(5));
                } else if (arg.startsWith("completion_file=")) {
                    completionFile = arg.substring("completion_file=".length()).trim();
                } else if (arg.startsWith("source_type=")) {
                    source = arg.substring(12).trim();
                } else if (arg.startsWith("max_bytes=")) {
                    bytes = Integer.parseInt(arg.substring(10));
                } else if (arg.startsWith("max_lines=")) {
                    lines = Integer.parseInt(arg.substring(10));
                } else if (arg.startsWith("max_items=")) {
                    items = Integer.parseInt(arg.substring(10));
                } else if (arg.startsWith("tool_profile=")) {
                    toolProfile = arg.substring("tool_profile=".length()).trim();
                }
            }
        }

        GhidrAssistMCPHeadlessServer mcpServer = GhidrAssistMCPHeadlessServer.getInstance();

        if (mcpServer.isRunning()) {
            Msg.info(this, "MCP server already running, updating program reference");
            mcpServer.setProgram(currentProgram);
            if (waitForClients) {
                waitUntilCancelled(mcpServer, completionFile);
            }
            return;
        }

        Msg.info(this, "Starting headless MCP server for: " + currentProgram.getName());
        mcpServer.start(currentProgram, host, port, toolProfile, source, new ghidrassistmcp.ReadBudget(bytes, lines, items));
        Msg.info(this, "Headless MCP server ready on " + host + ":" + port);
        if (waitForClients) {
            waitUntilCancelled(mcpServer, completionFile);
        }
    }

    private void waitUntilCancelled(GhidrAssistMCPHeadlessServer mcpServer, String completionFile) {
        // The script normally holds one transaction across run(). End only our own
        // transaction so tools commit independently and DomainFile.save can lock.
        end(true);
        try {
            mcpServer.enableFinishSession();
            Msg.info(this, "Headless MCP server wait mode enabled. Use finish_session or the configured completion file to stop");
            while (!monitor.isCancelled() && mcpServer.isRunning()) {
                if (mcpServer.isFinishRequested()) {
                    // Let the transport flush the acknowledgement before stopping Jetty.
                    Thread.sleep(500);
                    break;
                }
                if (completionFile != null && !completionFile.isBlank() && Files.isRegularFile(Path.of(completionFile))) {
                    Msg.info(this, "Headless MCP completion file observed; saving and closing the session");
                    break;
                }
                Thread.sleep(1000);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            try { mcpServer.stop(); } finally { start(); }
        }
    }
}

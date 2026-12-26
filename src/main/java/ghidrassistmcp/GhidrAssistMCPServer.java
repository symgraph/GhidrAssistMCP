/* 
 * 
 */
package ghidrassistmcp;

import java.time.Duration;
import java.util.List;
import java.util.EnumSet;
import java.net.URI;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.util.Map;
import java.util.function.BiFunction;

import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;
import org.eclipse.jetty.ee11.servlet.FilterHolder;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.server.McpServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.server.transport.HttpServletSseServerTransportProvider;
import io.modelcontextprotocol.server.transport.ManagedStreamableTransport;
import io.modelcontextprotocol.spec.McpSchema;

import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.prompts.McpPrompt;
import ghidrassistmcp.resources.McpResource;
import ghidrassistmcp.protocol.McpProgressMonitor;

/**
 * Hosts modern, classic and legacy transports on one Jetty server and one backend.
 */
public class GhidrAssistMCPServer {
    
    static final String INSTRUCTIONS =
        "Use explicit verb-noun tools such as get_pseudocode and get_disassembly. " +
        "Use list_project_files and open_program to begin. list_open_programs shows open targets. " +
        "Pass a unique program_name Project Path when several programs are open. " +
        "Modification tools change the Ghidra database. When an operation returns a task handle, " +
        "poll get_task_status to retrieve its result.";

    private final McpBackend backend;
    private final Duration sweepInterval;
    private ModernEndpoint modern;
    private final GhidrAssistMCPProvider provider;
    private Server jettyServer;
    private McpSyncServer sseServer;
    private McpSyncServer streamableServer;
    private final Runnable catalogListener = this::refreshToolCatalog;
    private final String host;
    private final int port;
    
    public GhidrAssistMCPServer(String host, int port, McpBackend backend) {
        this(host, port, backend, null);
    }
    
    public GhidrAssistMCPServer(String host, int port, McpBackend backend, GhidrAssistMCPProvider provider) {
        this(host, port, backend, provider, Duration.ofMinutes(30));
    }

    GhidrAssistMCPServer(String host, int port, McpBackend backend, GhidrAssistMCPProvider provider,
            Duration sweepInterval) {
        this.sweepInterval = sweepInterval;
        this.host = host;
        this.port = port;
        this.backend = backend;
        this.provider = provider;
    }
    
    public synchronized void start() throws Exception {
        if (jettyServer != null) {
            throw new IllegalStateException("MCP server already started");
        }
        Msg.info(this, "Starting MCP Server initialization...");
        
        try {
            // Create Jetty server
            Msg.info(this, "Creating Jetty server on port " + port);
            jettyServer = new Server();
            
            ServerConnector connector = new ServerConnector(jettyServer);
            connector.setHost(host);
            connector.setPort(port);
            jettyServer.addConnector(connector);

            // Create servlet context
            Msg.info(this, "Setting up servlet context");
            ServletContextHandler context = new ServletContextHandler(ServletContextHandler.SESSIONS);
            context.setContextPath("/");
            jettyServer.setHandler(context);
            context.addFilter(new FilterHolder((request, response, chain) -> {
                HttpServletRequest httpRequest = (HttpServletRequest) request;
                var origins = httpRequest.getHeaders("Origin");
                if (origins.hasMoreElements() &&
                        (!isAllowedOrigin(origins.nextElement(), httpRequest) || origins.hasMoreElements())) {
                    ((HttpServletResponse) response).sendError(403, "Origin is not allowed");
                    return;
                }
                chain.doFilter(request, response);
            }), "/*", EnumSet.of(DispatcherType.REQUEST));
            
            // Create MCP transport provider using custom ObjectMapper that ignores unknown properties
            Msg.info(this, "Creating MCP transport provider");
            ObjectMapper objectMapper = new ObjectMapper();
            objectMapper.configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
            JacksonMcpJsonMapper mapper = new JacksonMcpJsonMapper(objectMapper);
            String messageEndpoint = "/message";
            String mcpEndpoint = "/mcp";

            // Install the listener before taking the snapshot. Concurrent refreshes
            // wait for start() to publish all three registrations.
            if (backend instanceof GhidrAssistMCPBackend ghidraBackend) {
                ghidraBackend.addToolCatalogListener(catalogListener);
            }
            List<McpSchema.Tool> available = backend.getAvailableTools();
            modern = new ModernEndpoint(backend, mapper, available);
            modern.mount(context);

            var sseTransportProvider = HttpServletSseServerTransportProvider.builder()
                .jsonMapper(mapper)
                .messageEndpoint(messageEndpoint)
                .keepAliveInterval(Duration.ofSeconds(15))
                .build();
            var streamableTransportProvider = ManagedStreamableTransport.builder()
                .jsonMapper(mapper)
                .mcpEndpoint(mcpEndpoint)
                .sessionSweepInterval(sweepInterval)
                .keepAliveInterval(Duration.ofSeconds(15))
                .build();

            var sseServerBuilder = McpServer.sync(sseTransportProvider)
                .serverInfo(backend.getServerInfo())
                .capabilities(backend.getCapabilities())
                .instructions(INSTRUCTIONS);
            var streamableServerBuilder = McpServer.sync(streamableTransportProvider)
                .serverInfo(backend.getServerInfo())
                .capabilities(backend.getCapabilities())
                .instructions(INSTRUCTIONS);

            // Register each tool individually with its own handler
            for (McpSchema.Tool toolSchema : available) {
                String toolName = toolSchema.name();
                BiFunction<McpSyncServerExchange, McpSchema.CallToolRequest, McpSchema.CallToolResult> toolHandler =
                    (exchange, request) -> callTool(toolName, exchange, request);

                sseServerBuilder.toolCall(toolSchema, toolHandler);
                streamableServerBuilder.toolCall(toolSchema, toolHandler);
                Msg.info(this, "Registered tool with MCP server: " + toolName);
            }

            // Register MCP resources and prompts if backend supports them
            if (backend instanceof GhidrAssistMCPBackend ghidraBackend) {
                registerResources(sseServerBuilder, streamableServerBuilder, ghidraBackend);
                registerPrompts(sseServerBuilder, streamableServerBuilder, ghidraBackend);
            }

            sseServer = sseServerBuilder.build();
            streamableServer = streamableServerBuilder.build();
            ServletHolder sse = new ServletHolder("mcp-sse-transport", sseTransportProvider);
            sse.setAsyncSupported(true);
            context.addServlet(sse, "/sse");
            context.addServlet(sse, messageEndpoint);
            ServletHolder classic = new ServletHolder("mcp-streamable-transport", streamableTransportProvider);
            classic.setAsyncSupported(true);
            context.addServlet(classic, mcpEndpoint + "/*");

            jettyServer.start();
            String message = "MCP listening on port " + getBoundPort() + " (modern " + ModernEndpoint.PATH +
                ", classic /mcp, legacy /sse and /message)";
            Msg.info(this, message);
            if (provider != null) {
                provider.logSession(message);
                provider.logSession("Registered " + available.size() + " MCP tools");
                provider.logSession("Ready for MCP client connections");
            }
        } catch (Exception e) {
            Msg.error(this, "Exception during MCP Server startup: " + e.getMessage(), e);
            try {
                stop();
            } catch (Exception stopError) {
                e.addSuppressed(stopError);
            }
            throw e;
        }
    }
    
    public synchronized void stop() throws Exception {
        if (backend instanceof GhidrAssistMCPBackend ghidraBackend) {
            ghidraBackend.removeToolCatalogListener(catalogListener);
        }
        Exception failure = null;
        if (modern != null) {
            try {
                modern.close();
            } catch (RuntimeException error) {
                failure = error;
            } finally {
                modern = null;
            }
        }
        for (McpSyncServer server : new McpSyncServer[] { sseServer, streamableServer }) {
            if (server != null) {
                try {
                    server.closeGracefully();
                } catch (Exception error) {
                    if (failure == null) {
                        failure = error;
                    } else {
                        failure.addSuppressed(error);
                    }
                }
            }
        }
        sseServer = null;
        streamableServer = null;
        if (jettyServer != null) {
            try {
                jettyServer.stop();
                Msg.info(this, "GhidrAssistMCP Server stopped");
            } catch (Exception error) {
                if (failure == null) {
                    failure = error;
                } else {
                    failure.addSuppressed(error);
                }
            } finally {
                jettyServer = null;
            }
        }
        if (failure != null) {
            throw failure;
        }
    }

    /** Port assigned by Jetty, including an ephemeral test port requested as zero. */
    public int getBoundPort() {
        if (jettyServer == null || jettyServer.getConnectors().length == 0) {
            return -1;
        }
        return ((ServerConnector) jettyServer.getConnectors()[0]).getLocalPort();
    }

    /** Publish a consistent snapshot to each transport when tools or settings change. */
    public synchronized void refreshToolCatalog() {
        if (jettyServer == null) return;
        List<McpSchema.Tool> available = backend.getAvailableTools();
        Map<String, McpSchema.Tool> byName = new java.util.LinkedHashMap<>();
        available.forEach(tool -> byName.put(tool.name(), tool));
        modern.refreshToolCatalog(available);
        for (McpSyncServer server : new McpSyncServer[] { sseServer, streamableServer }) {
            var remaining = new java.util.LinkedHashMap<>(byName);
            for (McpSchema.Tool tool : server.listTools()) {
                if (tool.equals(byName.get(tool.name()))) {
                    remaining.remove(tool.name());
                } else {
                    server.removeTool(tool.name());
                }
            }
            for (McpSchema.Tool tool : remaining.values()) {
                server.addTool(new McpServerFeatures.SyncToolSpecification(tool,
                    (exchange, request) -> callTool(tool.name(), exchange, request)));
            }
        }
    }

    /** Monitored tools return their final result on the originating protocol request. */
    private McpSchema.CallToolResult callTool(String name, McpSyncServerExchange exchange,
            McpSchema.CallToolRequest request) {
        Object token = request.progressToken();
        if (!backend.supportsRequestMonitoring(name)) {
            return backend.callTool(name, request.arguments());
        }
        if (!McpProgressMonitor.supportsToken(token)) {
            return backend.callToolMonitored(name, request.arguments(), TaskMonitor.DUMMY);
        }
        try (McpProgressMonitor monitor = new McpProgressMonitor(token, exchange::progressNotification)) {
            return backend.callToolMonitored(name, request.arguments(), monitor);
        }
    }

    /** Native MCP clients omit Origin; browser clients must use the bound local origin. */
    private boolean isAllowedOrigin(String value, HttpServletRequest request) {
        try {
            URI origin = URI.create(value);
            String originHost = origin.getHost();
            boolean loopbackBinding = "localhost".equalsIgnoreCase(host)
                || "127.0.0.1".equals(host) || "::1".equals(host);
            boolean allowedHost = host.equalsIgnoreCase(originHost)
                || (loopbackBinding && ("localhost".equalsIgnoreCase(originHost)
                    || "127.0.0.1".equals(originHost) || "[::1]".equals(originHost)
                    || "::1".equals(originHost)));
            int originPort = origin.getPort() >= 0 ? origin.getPort()
                : "https".equalsIgnoreCase(origin.getScheme()) ? 443 : 80;
            return allowedHost && originPort == request.getLocalPort()
                && request.getScheme().equalsIgnoreCase(origin.getScheme())
                && origin.getRawUserInfo() == null && origin.getRawQuery() == null
                && origin.getRawFragment() == null
                && (origin.getRawPath() == null || origin.getRawPath().isEmpty());
        } catch (IllegalArgumentException error) {
            return false;
        }
    }

    public void setCurrentProgram(Program program) {
        backend.onProgramActivated(program);
    }

    /**
     * Register MCP prompts with the server builders.
     */
    @SuppressWarnings({ "unchecked", "rawtypes" })
    private void registerPrompts(McpServer.SyncSpecification sseServerBuilder,
                                  McpServer.SyncSpecification streamableServerBuilder,
                                  GhidrAssistMCPBackend ghidraBackend) {
        try {
            List<McpPrompt> prompts = ghidraBackend.getAvailablePrompts();
            java.util.List<McpServerFeatures.SyncPromptSpecification> promptSpecs = new java.util.ArrayList<>();

            for (McpPrompt prompt : prompts) {
                // Create McpSchema.Prompt for each prompt
                McpSchema.Prompt mcpPrompt = new McpSchema.Prompt(
                    prompt.getName(),
                    prompt.getDescription(),
                    prompt.getArguments()
                );

                // Create handler for getting the prompt
                BiFunction<McpSyncServerExchange, McpSchema.GetPromptRequest, McpSchema.GetPromptResult> promptHandler =
                    (exchange, request) -> {
                        Map<String, Object> rawArgs = request.arguments();
                        Map<String, String> args = new java.util.HashMap<>();
                        if (rawArgs != null) {
                            for (Map.Entry<String, Object> entry : rawArgs.entrySet()) {
                                args.put(entry.getKey(), entry.getValue() != null ? entry.getValue().toString() : null);
                            }
                        }
                        return ghidraBackend.generatePrompt(prompt, args);
                    };

                // Create specification
                McpServerFeatures.SyncPromptSpecification spec =
                    new McpServerFeatures.SyncPromptSpecification(mcpPrompt, promptHandler);
                promptSpecs.add(spec);
                Msg.info(this, "Prepared prompt for registration: " + prompt.getName());
            }

            // Register all prompts with both builders
            if (!promptSpecs.isEmpty()) {
                sseServerBuilder.prompts(promptSpecs);
                streamableServerBuilder.prompts(promptSpecs);
                Msg.info(this, "Registered " + promptSpecs.size() + " MCP prompts");
            }

        } catch (Exception e) {
            Msg.warn(this, "Failed to register MCP prompts: " + e.getMessage(), e);
        }
    }

    /**
     * Register MCP resources with the server builders.
     */
    @SuppressWarnings({ "unchecked", "rawtypes" })
    private void registerResources(McpServer.SyncSpecification sseServerBuilder,
                                   McpServer.SyncSpecification streamableServerBuilder,
                                   GhidrAssistMCPBackend ghidraBackend) {
        try {
            List<McpResource> resources = ghidraBackend.getAvailableResources();
            java.util.List<McpServerFeatures.SyncResourceTemplateSpecification> resourceSpecs = new java.util.ArrayList<>();

            for (McpResource resource : resources) {
                // Create McpSchema.Resource for each resource
                McpSchema.ResourceTemplate mcpResource = McpSchema.ResourceTemplate.builder()
                    .uriTemplate(resource.getUriPattern())
                    .name(resource.getName())
                    .description(resource.getDescription())
                    .mimeType(resource.getMimeType())
                    .build();

                // Create handler for reading the resource
                BiFunction<McpSyncServerExchange, McpSchema.ReadResourceRequest, McpSchema.ReadResourceResult> readHandler =
                    (exchange, request) -> {
                        String uri = request.uri();
                        String content = ghidraBackend.readResource(uri);

                        if (content == null) {
                            throw McpError.RESOURCE_NOT_FOUND.apply(uri);
                        }

                        McpSchema.ResourceContents contents = new McpSchema.TextResourceContents(
                            uri,
                            resource.getMimeType(),
                            content
                        );

                        return new McpSchema.ReadResourceResult(List.of(contents));
                    };

                // Create specification
                McpServerFeatures.SyncResourceTemplateSpecification spec =
                    new McpServerFeatures.SyncResourceTemplateSpecification(mcpResource, readHandler);
                resourceSpecs.add(spec);
                Msg.info(this, "Prepared resource for registration: " + resource.getName());
            }

            // Register all resources with both builders
            if (!resourceSpecs.isEmpty()) {
                sseServerBuilder.resourceTemplates(resourceSpecs);
                streamableServerBuilder.resourceTemplates(resourceSpecs);
                Msg.info(this, "Registered " + resourceSpecs.size() + " MCP resources");
            }

        } catch (Exception e) {
            Msg.warn(this, "Failed to register MCP resources: " + e.getMessage(), e);
        }
    }
}

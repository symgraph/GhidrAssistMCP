package ghidrassistmcp;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.jetty.ee11.servlet.ServletContextHandler;
import org.eclipse.jetty.ee11.servlet.ServletHolder;

import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.json.jackson2.JacksonMcpJsonMapper;
import io.modelcontextprotocol.modern.McpException;
import io.modelcontextprotocol.modern.McpSchema.CacheScope;
import io.modelcontextprotocol.modern.McpSchema.CallToolOutcome;
import io.modelcontextprotocol.modern.McpSchema.CallToolRequest;
import io.modelcontextprotocol.modern.McpSchema.CallToolResult;
import io.modelcontextprotocol.modern.McpSchema.Content;
import io.modelcontextprotocol.modern.McpSchema.GetPromptResult;
import io.modelcontextprotocol.modern.McpSchema.TextContent;
import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.McpSchema.Prompt;
import io.modelcontextprotocol.modern.McpSchema.PromptArgument;
import io.modelcontextprotocol.modern.McpSchema.ReadResourceResult;
import io.modelcontextprotocol.modern.McpSchema.ResourceTemplate;
import io.modelcontextprotocol.modern.McpSchema.TextResourceContents;
import io.modelcontextprotocol.modern.McpSchema.Tool;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpChangeFeed;
import io.modelcontextprotocol.modern.server.feature.McpSyncPrompt;
import io.modelcontextprotocol.modern.server.feature.McpSyncPromptRepository;
import io.modelcontextprotocol.modern.server.feature.McpSyncResource;
import io.modelcontextprotocol.modern.server.feature.McpSyncResourceRepository;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;
import io.modelcontextprotocol.modern.server.feature.McpSyncToolRepository;
import io.modelcontextprotocol.modern.server.feature.PromptsFeature;
import io.modelcontextprotocol.modern.server.feature.PromptsPage;
import io.modelcontextprotocol.modern.server.feature.ResourceTemplatesPage;
import io.modelcontextprotocol.modern.server.feature.ResourcesFeature;
import io.modelcontextprotocol.modern.server.feature.ResourcesPage;
import io.modelcontextprotocol.modern.server.feature.ServerChange;
import io.modelcontextprotocol.modern.server.feature.ToolsFeature;
import io.modelcontextprotocol.modern.server.feature.ToolsPage;
import io.modelcontextprotocol.modern.server.transport.HttpServletMcpTransport;
import io.modelcontextprotocol.server.transport.ServerHttpHeaderValidator;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema;

import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.prompts.McpPrompt;
import ghidrassistmcp.resources.McpResource;
import ghidrassistmcp.protocol.McpProgressMonitor;

/** Stateless MCP 2026-07-28 adapter. Keep modern SDK records out of the shared backend. */
final class ModernEndpoint implements AutoCloseable {
    static final String PATH = "/mcp-modern";

    private final McpBackend backend;
    private final JacksonMcpJsonMapper mapper;
    private final McpChangeFeed changes = new McpChangeFeed();
    private final HttpServletMcpTransport transport;
    private volatile Catalog catalog;

    ModernEndpoint(McpBackend backend, JacksonMcpJsonMapper mapper, List<McpSchema.Tool> available) {
        this.backend = backend;
        this.mapper = mapper;
        this.catalog = index(available);
        var builder = McpServer.builder()
            .serverInfo(convert(backend.getServerInfo(), Implementation.class))
            .instructions(GhidrAssistMCPServer.INSTRUCTIONS)
            .jsonMapper(mapper)
            .feature(ToolsFeature.ofSync(new ToolRepository(), mapper,
                McpJsonDefaults.getSchemaValidator(), 0L, CacheScope.PRIVATE))
            .subscriptions(changes);

        if (backend instanceof GhidrAssistMCPBackend ghidra) {
            builder.feature(ResourcesFeature.ofSync(new ResourceRepository(ghidra), mapper,
                0L, CacheScope.PRIVATE));
            builder.feature(PromptsFeature.ofSync(new PromptRepository(ghidra), mapper,
                0L, CacheScope.PRIVATE));
        }

        transport = HttpServletMcpTransport.builder(builder.build())
            .jsonMapper(mapper)
            .endpoint(PATH)
            // The common Jetty filter checks Origin against the actual bound host and port.
            .httpHeaderValidator(ServerHttpHeaderValidator.NOOP)
            .keepAliveInterval(Duration.ofSeconds(15))
            .build();
    }

    void mount(ServletContextHandler context) {
        ServletHolder servlet = new ServletHolder("mcp-modern", transport);
        servlet.setAsyncSupported(true);
        context.addServlet(servlet, PATH);
    }

    @Override
    public void close() {
        transport.closeGracefully();
    }

    void refreshToolCatalog(List<McpSchema.Tool> available) {
        catalog = index(available);
        changes.broadcast(new ServerChange.ToolsListChanged());
    }

    // Publish names, schemas and handlers together. Backend execution still checks enablement.
    private record Catalog(ToolsPage page, Map<String, McpSyncTool> handlers) {}

    private Catalog index(List<McpSchema.Tool> available) {
        Map<String, McpSyncTool> tools = new LinkedHashMap<>();
        for (McpSchema.Tool tool : available) {
            tools.put(tool.name(), McpSyncTool.of(convert(tool, Tool.class),
                (ctx, request) -> callTool(tool.name(), ctx, request)));
        }
        return new Catalog(ToolsPage.of(tools.values().stream().map(McpSyncTool::definition).toList()),
            Map.copyOf(tools));
    }

    /** Monitored tools return their final result on the originating protocol request. */
    private McpSyncResponse<CallToolOutcome> callTool(String name, McpRequestContext ctx,
            CallToolRequest request) {
        Object token = ctx.progressToken();
        Map<String, Object> arguments = request.arguments();
        if (!backend.supportsRequestMonitoring(name)) {
            return McpSyncResponse.result(toolResult(backend.callTool(name, arguments)));
        }
        if (!McpProgressMonitor.supportsToken(token)) {
            return McpSyncResponse.result(toolResult(
                backend.callToolMonitored(name, arguments, TaskMonitor.DUMMY)));
        }
        return McpSyncResponse.streaming(notifier -> {
            try (McpProgressMonitor monitor = new McpProgressMonitor(token, progress ->
                    notifier.progress(progress.progress(), progress.total(), progress.message()))) {
                return toolResult(backend.callToolMonitored(name, arguments, monitor));
            }
        });
    }

    private CallToolResult toolResult(McpSchema.CallToolResult result) {
        // Keep large structured payloads intact. Only SDK-specific content needs adapting.
        var content = result.content().stream().map(this::content).toList();
        return new CallToolResult(content, result.structuredContent(), result.isError(), null, result.meta());
    }

    private Content content(McpSchema.Content item) {
        if (item instanceof McpSchema.TextContent text && text.annotations() == null) {
            return new TextContent(null, text.text(), text.meta());
        }
        return convert(item, Content.class);
    }

    /** Classic and modern schema records share their wire form, so convert through JSON. */
    private <T> T convert(Object value, Class<T> type) {
        return mapper.convertValue(value, type);
    }

    private final class ToolRepository implements McpSyncToolRepository {
        @Override
        public ToolsPage list(McpRequestContext ctx, String cursor) {
            return catalog.page();
        }

        @Override
        public McpSyncTool find(McpRequestContext ctx, String name) {
            return catalog.handlers().get(name);
        }
    }

    /** Program resources are URI templates; there are no concrete resources to list. */
    private final class ResourceRepository implements McpSyncResourceRepository {
        private final GhidrAssistMCPBackend ghidraBackend;

        ResourceRepository(GhidrAssistMCPBackend ghidraBackend) {
            this.ghidraBackend = ghidraBackend;
        }

        @Override
        public ResourcesPage list(McpRequestContext ctx, String cursor) {
            return ResourcesPage.of(List.of());
        }

        @Override
        public ResourceTemplatesPage listTemplates(McpRequestContext ctx, String cursor) {
            return ResourceTemplatesPage.of(ghidraBackend.getAvailableResources().stream()
                .map(resource -> ResourceTemplate.builder(resource.getUriPattern(), resource.getName())
                    .description(resource.getDescription())
                    .mimeType(resource.getMimeType())
                    .build())
                .toList());
        }

        @Override
        public McpSyncResource find(McpRequestContext ctx, String uri) {
            McpResource resource = ghidraBackend.getResourceRegistry().findResource(uri);
            if (resource == null) {
                return null;
            }
            return McpSyncResource.of((readContext, request) -> {
                String content;
                try {
                    content = ghidraBackend.readResource(uri);
                } catch (McpError notFound) {
                    content = null;
                }
                if (content == null) {
                    throw McpException.invalidParams("Unknown resource: " + uri, Map.of("uri", uri));
                }
                return McpSyncResponse.result(ReadResourceResult.builder(List.of(
                    TextResourceContents.builder(uri, content).mimeType(resource.getMimeType()).build()))
                    .build());
            });
        }
    }

    private final class PromptRepository implements McpSyncPromptRepository {
        private final GhidrAssistMCPBackend ghidraBackend;

        PromptRepository(GhidrAssistMCPBackend ghidraBackend) {
            this.ghidraBackend = ghidraBackend;
        }

        @Override
        public PromptsPage list(McpRequestContext ctx, String cursor) {
            return PromptsPage.of(ghidraBackend.getAvailablePrompts().stream()
                .map(this::definition).toList());
        }

        @Override
        public McpSyncPrompt find(McpRequestContext ctx, String name) {
            for (McpPrompt prompt : ghidraBackend.getAvailablePrompts()) {
                if (prompt.getName().equals(name)) {
                    return McpSyncPrompt.of(definition(prompt), (getContext, request) -> {
                        Map<String, String> args = request.arguments() != null
                            ? new java.util.HashMap<>(request.arguments()) : new java.util.HashMap<>();
                        return McpSyncResponse.result(convert(ghidraBackend.generatePrompt(prompt, args),
                            GetPromptResult.class));
                    });
                }
            }
            return null;
        }

        private Prompt definition(McpPrompt prompt) {
            return Prompt.builder(prompt.getName())
                .description(prompt.getDescription())
                .arguments(prompt.getArguments().stream()
                    .map(argument -> convert(argument, PromptArgument.class)).toList())
                .build();
        }
    }
}

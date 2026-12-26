package ghidrassistmcp;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.model.listing.Program;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

/** Exercises the real HTTP transport without a CodeBrowser. */
class StreamableHttpIntegrationTest {
    private final ObjectMapper mapper = new ObjectMapper();
    private final HttpClient client = HttpClient.newBuilder()
        .connectTimeout(Duration.ofSeconds(5)).build();
    private volatile Program fixture;
    private GhidrAssistMCPBackend backend;
    private GhidrAssistMCPServer server;
    private URI endpoint;
    private String sessionId;
    private int requestId;

    @BeforeEach
    void startServerWithoutProgram() throws Exception {
        backend = new GhidrAssistMCPBackend() {
            @Override public Program getCurrentProgram() { return fixture; }
        };
        server = new GhidrAssistMCPServer("127.0.0.1", 0, backend);
        server.start();
        endpoint = URI.create("http://127.0.0.1:" + server.getBoundPort() + "/mcp");

        initialize();
    }

    private void initialize() throws Exception {
        sessionId = null;
        HttpResponse<String> initialized = send("initialize", Map.of(
            "protocolVersion", "2025-11-25",
            "capabilities", Map.of(),
            "clientInfo", Map.of("name", "integration-test", "version", "1.0")), true);
        assertEquals(200, initialized.statusCode(), initialized.body());
        assertEquals("2025-11-25", json(initialized).path("result")
            .path("protocolVersion").asText());
        assertEquals("3.4.0", json(initialized).path("result")
            .path("serverInfo").path("version").asText());
        sessionId = initialized.headers().firstValue("Mcp-Session-Id").orElse(null);
        HttpResponse<String> ready = send("notifications/initialized", Map.of(), false);
        assertTrue(ready.statusCode() == 200 || ready.statusCode() == 202, ready.body());
    }

    @AfterEach
    void stopServer() throws Exception {
        client.shutdownNow();
        if (server != null) {
            server.stop();
        }
        if (backend != null) {
            backend.shutdown();
        }
    }

    @Test
    void idleSessionsExpireAndServerCanRestartWithBothProtocols() throws Exception {
        server.stop();
        Duration interval = Duration.ofMillis(400);
        server = new GhidrAssistMCPServer("127.0.0.1", 0, backend, null, interval);
        server.start();
        endpoint = URI.create("http://127.0.0.1:" + server.getBoundPort() + "/mcp");
        initialize();
        String idle = sessionId;
        initialize();
        String active = sessionId;
        // Allow multiple sweep boundaries. Pinging the idle session would reset its age.
        long deadline = System.nanoTime() + interval.multipliedBy(3).toNanos();
        do {
            Thread.sleep(50);
            assertEquals(200, send("ping", Map.of(), true).statusCode());
        } while (System.nanoTime() < deadline);
        sessionId = idle;
        assertEquals(404, send("ping", Map.of(), true).statusCode());
        server.stop();
        server.start();
        endpoint = URI.create("http://127.0.0.1:" + server.getBoundPort() + "/mcp");
        sessionId = active;
        assertEquals(404, send("ping", Map.of(), true).statusCode());
        initialize();
        assertEquals(200, send("ping", Map.of(), true).statusCode());
        assertTrue(modern("server/discover", Map.of()).has("capabilities"));
    }

    @Test
    void discoversExplicitToolsBeforeOpeningAProgram() throws Exception {
        Set<String> names = toolNames();
        assertTrue(names.containsAll(Set.of("get_pseudocode", "get_disassembly",
            "get_function_hash", "get_function_byte_pattern", "get_function_prototype",
            "list_project_files", "open_program", "create_project", "open_project",
            "save_project", "close_project", "save_program", "clear_code_units", "inspect_dispatch_table", "preview_structure",
            "compare_function_signatures", "search_string_fragments")), names.toString());
        assertFalse(names.contains("get_code"));
        assertFalse(names.contains("get_function_signature"));
        assertFalse(names.contains("scripts"));
    }

    @Test @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void readsRecoveryEvidenceOverHttpWithProgramSelection() throws Exception {
        if (!Application.isInitialized()) {
            var config = new ApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(new ghidra.GhidraApplicationLayout(
                new java.io.File(System.getProperty("mcp.testGhidraInstallDir"))), config);
        }
        ghidra.util.classfinder.ClassSearcher.search(ghidra.util.task.TaskMonitor.DUMMY);
        ghidra.framework.protocol.ghidra.Handler.registerHandler();
        var project = GhidraProject.openProject(System.getenv("GHIDRASSIST_RECOVERY_DIR"), "cpp_lab");
        try {
            fixture = project.openProgram("/", "cpp-moderate", true);
            long revision = fixture.getModificationNumber();
            var symbol = fixture.getSymbolTable().getSymbols("vtable").next();
            String table = symbol.getAddress().toString();
            assertEquals(4, recovery("inspect_dispatch_table", Map.of("address", table))
                .at("/tables/0/slots").size());
            assertFalse(recovery("search_string_fragments", Map.of("text", "meter.cpp")).path("matches").isEmpty());
            assertEquals(2, recovery("compare_function_signatures", Map.of("function", "billing::quote_tariff"))
                .path("rename_preview").size());
            assertFalse(recovery("preview_structure", Map.of("function", "billing::Linear::charge",
                "variable_name", "this")).path("fields").isEmpty());
            var args = new java.util.HashMap<String,Object>();
            args.put("function","billing::quote_tariff");
            args.put("max_lines",2);
            var page = recovery("get_disassembly", args);
            assertTrue(page.path("truncated").asBoolean());
            args.put("continuation",page.path("continuation").asText());
            assertTrue(recovery("get_disassembly",args).path("offset").asInt() > 0);
            var typedPage = recovery("inspect_dispatch_table",Map.of("address",table,"max_bytes",1024));
            assertEquals("fields",typedPage.path("page_kind").asText(),typedPage.toString());
            assertEquals(revision, fixture.getModificationNumber());
        } finally {
            fixture = null;
            project.close();
        }
    }

    private JsonNode modern(String method, Map<String, ?> params) throws Exception {
        var request = ModernMcpRequests.request(endpoint.resolve("/mcp-modern"),
            ModernMcpRequests.message(++requestId, method, params), Duration.ofSeconds(20));
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), response.body());
        assertFalse(json(response).has("error"), response.body());
        return json(response).path("result");
    }

    @Test
    void bothProtocolsExposeEquivalentToolContracts() throws Exception {
        var classic = json(send("tools/list", Map.of(), true)).path("result").path("tools");
        var expected = new java.util.HashMap<String, JsonNode>();
        classic.forEach(tool -> expected.put(tool.path("name").asText(), tool));
        var modernTools = modern("tools/list", Map.of()).path("tools");
        assertFalse(expected.isEmpty());
        for (var tool : modernTools) {
            String name = tool.path("name").asText();
            var original = expected.remove(name);
            org.junit.jupiter.api.Assertions.assertNotNull(original, name);
            for (String field : java.util.List.of("inputSchema", "outputSchema", "annotations", "description")) {
                assertEquals(original.path(field), tool.path(field), name + " " + field);
            }
        }
        assertTrue(expected.isEmpty(), expected.keySet().toString());
    }

    private JsonNode recovery(String name, Map<String, Object> args) throws Exception {
        var arguments = new java.util.HashMap<>(args);
        arguments.put("program_name", "/cpp-moderate");
        var response = send("tools/call", Map.of("name", name, "arguments", arguments), true);
        JsonNode result = json(response).path("result");
        assertFalse(result.path("isError").asBoolean(), response.body());
        assertTrue(result.path("structuredContent").isObject(), response.body());
        var modernResult = modern("tools/call", Map.of("name", name, "arguments", arguments));
        assertEquals(result.path("structuredContent"), modernResult.path("structuredContent"), name);
        return result.path("structuredContent");
    }

    @Test
    void readBeforeProgramOpenReturnsToolError() throws Exception {
        HttpResponse<String> response = send("tools/call", Map.of(
            "name", "get_pseudocode", "arguments", Map.of("function", "main")), true);
        assertEquals(200, response.statusCode(), response.body());
        assertTrue(json(response).path("result").path("isError").asBoolean(), response.body());
    }

    @Test
    void projectControlsReturnToolErrorsWithoutAGuiAndLeaveServerReachable() throws Exception {
        for (String tool : new String[] {"save_project", "close_project"}) {
            HttpResponse<String> response = send("tools/call", Map.of(
                "name", tool, "arguments", Map.of()), true);
            assertEquals(200, response.statusCode(), response.body());
            JsonNode result = json(response).path("result");
            assertTrue(result.path("isError").asBoolean(), response.body());
            assertFalse(result.path("content").toString().contains("No program is open."), response.body());
        }
        assertTrue(toolNames().contains("open_project"));
    }

    @Test
    void resourcesAreTemplatesAndUnknownProgramsFail() throws Exception {
        HttpResponse<String> templates = send("resources/templates/list", Map.of(), true);
        assertEquals(200, templates.statusCode(), templates.body());
        assertEquals(6, json(templates).path("result").path("resourceTemplates").size());
        HttpResponse<String> resources = send("resources/list", Map.of(), true);
        assertEquals(200, resources.statusCode(), resources.body());
        for (JsonNode resource : json(resources).path("result").path("resources")) {
            assertFalse(resource.path("uri").asText().contains("{"));
        }
        HttpResponse<String> missing = send("resources/read", Map.of(
            "uri", "ghidra://program/missing/info"), true);
        assertEquals(200, missing.statusCode(), missing.body());
        assertTrue(json(missing).path("error").isObject(), missing.body());
    }

    @Test
    void rejectsAnUntrustedBrowserOrigin() throws Exception {
        HttpRequest request = HttpRequest.newBuilder(endpoint)
            .timeout(Duration.ofSeconds(10))
            .header("Origin", "https://untrusted.example")
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .POST(HttpRequest.BodyPublishers.ofString("{}"))
            .build();
        assertEquals(403, client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
    }

    @Test
    void projectDeletionWithoutAProjectReturnsAnError() throws Exception {
        HttpResponse<String> response = send("tools/call", Map.of(
            "name", "delete_project_file", "arguments", Map.of("path", "/missing", "confirm", true)), true);
        assertEquals(200, response.statusCode(), response.body());
        assertTrue(json(response).path("result").path("isError").asBoolean(), response.body());
    }

    @Test
    void toolSettingsUpdateAnExistingClientConnection() throws Exception {
        assertTrue(toolNames().contains("get_pseudocode"));
        backend.setToolEnabled("get_pseudocode", false);
        server.refreshToolCatalog();
        assertFalse(toolNames().contains("get_pseudocode"));
        backend.setToolEnabled("get_pseudocode", true);
        server.refreshToolCatalog();
        assertTrue(toolNames().contains("get_pseudocode"));
    }

    private Set<String> toolNames() throws Exception {
        HttpResponse<String> response = send("tools/list", Map.of(), true);
        assertEquals(200, response.statusCode(), response.body());
        Set<String> names = new HashSet<>();
        for (JsonNode tool : json(response).path("result").path("tools")) {
            names.add(tool.path("name").asText());
        }
        return names;
    }

    private HttpResponse<String> send(String method, Map<String, ?> params,
            boolean hasId) throws Exception {
        Map<String, Object> message = new java.util.LinkedHashMap<>();
        message.put("jsonrpc", "2.0");
        if (hasId) {
            message.put("id", ++requestId);
        }
        message.put("method", method);
        message.put("params", params);
        HttpRequest.Builder request = HttpRequest.newBuilder(endpoint)
            .timeout(Duration.ofSeconds(10))
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2025-11-25")
            .POST(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(message)));
        if (sessionId != null) {
            request.header("Mcp-Session-Id", sessionId);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private JsonNode json(HttpResponse<String> response) throws Exception {
        String body = response.body();
        if (response.headers().firstValue("Content-Type").orElse("")
                .startsWith("text/event-stream")) {
            String data = body.lines().filter(line -> line.startsWith("data:"))
                .map(line -> line.substring(5).trim())
                .reduce((left, right) -> right).orElseThrow();
            return mapper.readTree(data);
        }
        return mapper.readTree(body);
    }
}

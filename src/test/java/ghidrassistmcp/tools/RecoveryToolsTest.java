package ghidrassistmcp.tools;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.framework.protocol.ghidra.Handler;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import ghidrassistmcp.decompiler.DecompilerService;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema;

class RecoveryToolsTest {
    private static final ObjectMapper JSON = new ObjectMapper();
    private final DecompilerService service = new DecompilerService(p -> null);

    @BeforeAll static void initialize() throws Exception {
        if (!Application.isInitialized()) {
            var config = new ApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(new GhidraApplicationLayout(
                new File(System.getProperty("mcp.testGhidraInstallDir"))), config);
        }
    }

    private JsonNode run(RecoveryTool tool, Program p, Map<String, Object> args) throws Exception {
        long revision = p.getModificationNumber();
        var result = tool.execute(args, p);
        String text = ((McpSchema.TextContent) result.content().getFirst()).text();
        assertFalse(Boolean.TRUE.equals(result.isError()), text);
        assertEquals(revision, p.getModificationNumber(), tool.getName());
        var validation = McpJsonDefaults.getSchemaValidator().validate(tool.getOutputSchema(), result.structuredContent());
        assertTrue(validation.valid(), validation.errorMessage());
        JsonNode node = JSON.readTree(text);
        assertEquals(node, JSON.readTree(JSON.writeValueAsString(result.structuredContent())));
        return node;
    }

    @Test void findsOverlappingAndWideSpansWithoutDefiningData() throws Exception {
        var builder = new ProgramBuilder("spans", ProgramBuilder._X86);
        try {
            var program = builder.getProgram();
            builder.createMemory("data", "1000", 16);
            builder.setBytes("1000", "02 61 61 61 41 00 42 00 00 41 00 42 00 00 00 00");
            var tool = new SearchStringFragmentsTool();
            var hits = run(tool, program, Map.of("text", "aa"));
            assertEquals(2, hits.path("matches").size());
            assertEquals(2, hits.at("/matches/0/possible_lengths/0/value").asInt());
            assertTrue(run(tool, program, Map.of("text", "aa", "limit", 1)).path("truncated").asBoolean());
            assertEquals("00001004", run(tool, program, Map.of("text", "AB", "encoding", "UTF-16LE"))
                .at("/matches/0/address").asText());
            assertEquals("00001008", run(tool, program, Map.of("text", "AB", "encoding", "UTF-16BE"))
                .at("/matches/0/address").asText());
            assertTrue(tool.execute(Map.of("text", "é", "encoding", "US-ASCII"), program).isError());
            assertTrue(tool.execute(Map.of("text", ""), program).isError());
            assertTrue(tool.execute(Map.of("text", "foo", "limit", 0), program).isError());
            var monitor = new TaskMonitorAdapter(true);
            monitor.cancel();
            assertTrue(tool.executeMonitored(Map.of("text", "aa"), program, null, monitor).isError());
        } finally { builder.dispose(); }
    }

    @Test void detects32BitHeadersAndUnresolvedExecutableSlots() throws Exception {
        var b = new ProgramBuilder("tables", ProgramBuilder._X86);
        try {
            Program p = b.getProgram();
            b.createMemory("data", "1000", 128);
            var code = b.createMemory("code", "2000", 16);
            p.withTransaction("permissions", () -> code.setExecute(true));
            b.setBytes("1000", "00 00 00 00 60 10 00 00 00 20 00 00 04 20 00 00");
            b.setBytes("1020", "00 00 00 00 08 00 00 00 04 00 00 00 08 20 00 00");
            b.setBytes("1040", "60 10 00 00 70 10 00 00 78 56 34 12 0c 20 00 00");
            var tool = new InspectDispatchTableTool(service);
            for (var pair : Map.of("1000", "itanium", "1020", "rust", "1040", "go", "1008", "plain").entrySet()) {
                var table = run(tool, p, Map.of("address", pair.getKey())).at("/tables/0");
                assertEquals(pair.getValue(), table.path("abi").asText(), table.toString());
                assertEquals("unresolved_executable", table.at("/slots/0/status").asText());
            }
            assertTrue(tool.execute(Map.of("address", "107e"), p).isError());
            assertTrue(tool.execute(Map.of("address", "1020", "abi", "xyz"), p).isError());
            assertTrue(tool.execute(Map.of("call_site", "1000"), p).isError());
            assertTrue(tool.execute(Map.of(), p).isError());
        } finally { b.dispose(); }
    }

    private GhidraProject project(String name) throws Exception {
        ClassSearcher.search(TaskMonitor.DUMMY);
        Handler.registerHandler();
        return GhidraProject.openProject(System.getenv("GHIDRASSIST_RECOVERY_DIR"), name + "_lab");
    }

    @Test @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void previewsFieldsAndComparesSignaturesWithoutWriting() throws Exception {
        var project = project("c");
        try {
            var p = project.openProgram("/", "c-moderate", true);
            var tool = new PreviewStructureTool(service);
            var layout = run(tool, p, Map.of("function", "quote_meter", "variable_name", "m"));
            assertEquals(16, layout.get("minimum_size").asInt(), layout.toString());
            assertEquals(5, layout.path("fields").size(), layout.toString());
            var book = run(tool, p, Map.of("function", "total_ledger", "variable_name", "book"));
            assertTrue(book.path("strides").toString().contains("\"bytes\":16"));
            assertEquals(5, layout.at("/proposal/fields").size());
            assertTrue(book.toString().contains("callee"), book.toString());
            assertTrue(tool.execute(Map.of("function", "quote_meter", "variable_name", "missing"), p).isError());
            var compare = new CompareFunctionSignaturesTool(service);
            var answer = run(compare, p, Map.of("function", "quote_meter"));
            assertEquals(2, answer.at("/stored/parameters").size());
            assertEquals(2, answer.at("/decompiled/parameters").size());
            assertEquals(2, answer.at("/calls/0/arguments").size(), answer.toString());
            String key = answer.at("/rename_preview/0/key").asText();
            var preview = run(compare, p, Map.of("function", "quote_meter", "renames", Map.of(key, "meter")));
            assertEquals("meter", preview.at("/rename_preview/0/proposed_name").asText());
            String otherKey = answer.at("/rename_preview/1/key").asText();
            var duplicate = run(compare, p, Map.of("function", "quote_meter",
                "renames", Map.of(key, "same_name", otherKey, "same_name")));
            assertTrue(duplicate.at("/rename_preview/0/name_conflict").asBoolean());
            assertTrue(duplicate.at("/rename_preview/1/name_conflict").asBoolean());
            assertTrue(compare.execute(Map.of("function", "quote_meter", "renames", Map.of("bad", "n")), p).isError());
        } finally { project.close(); }
    }

    @Test @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void inspectsAdjacentCppTablesAndRuntimeSlot() throws Exception {
        var project = project("cpp");
        try {
            var p = project.openProgram("/", "cpp-moderate", true);
            var tool = new InspectDispatchTableTool(service);
            var symbol = p.getSymbolTable().getSymbols("vtable");
            int count = 0;
            while (symbol.hasNext()) {
                var table = symbol.next();
                if (!table.getName(true).startsWith("billing::")) continue;
                var answer = run(tool, p, Map.of("address", table.getAddress().toString()));
                assertEquals("itanium", answer.at("/tables/0/abi").asText(), answer.toString());
                assertEquals(4, answer.at("/tables/0/slots").size(), answer.toString());
                count++;
            }
            assertEquals(2, count);
            var target = FunctionLookup.findByName(p, "billing::quote_tariff");
            var stripped = project.openProgram("/", "cpp-moderate-stripped", true);
            var indirect = indirectCalls(stripped, target.getEntryPoint().toString());
            var site = run(tool, stripped, Map.of("call_site", indirect.get(1)));
            assertEquals(8, site.at("/call_site/displacement").asInt(), site.toString());
        } finally { project.close(); }
    }

    private static List<String> indirectCalls(Program p, String function) {
        var addresses = new java.util.ArrayList<String>();
        var fn = FunctionLookup.findByName(p, function);
        for (var inst : p.getListing().getInstructions(fn.getBody(), true)) {
            if (inst.getFlowType().isCall() && inst.getFlowType().isComputed()) addresses.add(inst.getAddress().toString());
        }
        return addresses;
    }

    @Test @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void rustFragmentAndMaskedTraitDispatch() throws Exception {
        var project = project("rust");
        try {
            var p = project.openProgram("/", "rust-moderate-stripped", true);
            var span = run(new SearchStringFragmentsTool(), p, Map.of("text", "meter.rs"));
            assertTrue(span.toString().contains("\"fragment_offset\":1"), span.toString());
            var twin = project.openProgram("/", "rust-moderate", true);
            var rust = run(new PreviewStructureTool(service), twin,
                Map.of("function", "quote_meter", "variable_name", "m"));
            assertEquals(24, rust.path("minimum_size").asInt(), rust.toString());
            assertEquals(5, rust.at("/proposal/fields").size(), rust.toString());
            assertEquals(16, rust.at("/fields/4/widths/0").asInt());
            var fn = FunctionLookup.findByName(twin, "total_ledger");
            var site = indirectCalls(p, fn.getEntryPoint().toString()).getFirst();
            var result = run(new InspectDispatchTableTool(service), p, Map.of("call_site", site));
            assertEquals(2, result.path("tables").size(), result.toString());
            for (var table : result.path("tables")) {
                assertEquals("rust", table.get("abi").asText());
                assertTrue(table.at("/slots/0/matches_displacement").asBoolean(), table.toString());
            }
        } finally { project.close(); }
    }

    @Test @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void goRecordAndInterfaceDispatch() throws Exception {
        var project = project("go");
        try {
            var p = project.openProgram("/", "go-moderate", true);
            var layout = run(new PreviewStructureTool(service), p,
                Map.of("function", "main.quoteMeter", "variable_name", "m"));
            assertEquals(24, layout.path("minimum_size").asInt(), layout.toString());
            assertEquals(5, layout.at("/proposal/fields").size(), layout.toString());
            assertEquals(16, layout.at("/fields/4/widths/0").asInt());
            var signature = run(new CompareFunctionSignaturesTool(service), p,
                Map.of("function", "main.totalLedger"));
            assertTrue(signature.at("/stored/parameters/0/split_storage").asBoolean());
            assertTrue(signature.path("warnings").toString().contains("ABI locations"));
            var fn = FunctionLookup.findByName(p, "main.totalLedger");
            var stripped = project.openProgram("/", "go-moderate-stripped", true);
            var site = indirectCalls(stripped, fn.getEntryPoint().toString()).getFirst();
            var tool = new InspectDispatchTableTool(service);
            var result = run(tool, stripped, Map.of("call_site", site));
            assertEquals(24, result.at("/call_site/displacement").asInt(), result.toString());
            var symbols = p.getSymbolTable().getAllSymbols(false);
            boolean checked = false;
            while (symbols.hasNext()) {
                var symbol = symbols.next();
                if (!symbol.getName().contains("itab") || !symbol.getName().contains("Discount")) continue;
                var answer = run(tool, stripped, Map.of("address", symbol.getAddress().toString(), "call_site", site));
                assertEquals("go", answer.at("/tables/0/abi").asText(), answer.toString());
                assertTrue(answer.at("/tables/0/slots/0/matches_displacement").asBoolean(), answer.toString());
                checked = true;
            }
            assertTrue(checked);
        } finally { project.close(); }
    }
}

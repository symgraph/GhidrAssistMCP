package ghidrassistmcp.tools;

import static org.junit.jupiter.api.Assertions.*;

import java.io.File;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import ghidra.GhidraApplicationLayout;
import ghidra.base.project.GhidraProject;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.AddressSetView;
import ghidra.framework.Application;
import ghidra.framework.ApplicationConfiguration;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.DataStub;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidra.util.task.TaskMonitorAdapter;
import io.modelcontextprotocol.json.McpJsonDefaults;
import io.modelcontextprotocol.spec.McpSchema;

class ListingQueriesTest {
    private ProgramBuilder builder;
    private Program program;

    @BeforeAll static void initializeGhidra() throws Exception {
        if (!Application.isInitialized()) {
            var layout = new GhidraApplicationLayout(new File(System.getProperty("mcp.testGhidraInstallDir")));
            var config = new ApplicationConfiguration();
            config.setInitializeLogging(false);
            Application.initializeApplication(layout, config);
        }
    }

    @BeforeEach void createProgram() throws Exception {
        builder = new ProgramBuilder("listing-test", ProgramBuilder._X86);
        program = builder.getProgram();
        builder.createMemory("test", "1000", 64);
        builder.createLabel("1000", "y", "x");
        builder.applyDataType("1000", DWordDataType.dataType);
    }

    @AfterEach void releaseProgram() {
        if (builder != null) builder.dispose();
    }

    @Test void listsOnlyActualClassesIncludingEmptyNestedClasses() throws Exception {
        var tool = new ClassTool();
        assertTrue(text(tool.execute(Map.of("action", "list"), program)).contains("No classes found"));
        builder.createClassNamespace("Widget", "x", SourceType.USER_DEFINED);
        builder.createClassNamespace("Other", "x", SourceType.USER_DEFINED);
        var page = tool.execute(Map.of("action", "list", "pattern", "X::", "case_sensitive", false,
            "offset", 1, "limit", 1), program);
        assertTrue(text(page).contains("- x::Widget\n"));
        assertTrue(text(page).contains("Showing 1 of 2"));
    }

    @Test void readsItaniumSlotsInOrderAndStopsBeforeAdjacentTable() throws Exception {
        builder.createClassNamespace("Widget", "x", SourceType.USER_DEFINED);
        builder.createLabel("1004", "vtable", "x::Widget");
        builder.setBytes("1004", "00 00 00 00 00 10 00 00 30 10 00 00 31 10 00 00");
        builder.applyDataType("1004", DWordDataType.dataType);
        builder.setBytes("1014", "00 00 00 00 00 10 00 00 32 10 00 00");
        builder.setBytes("1030", "c3 c3 c3", true);
        builder.createFunction("1030");
        builder.createFunction("1031");
        builder.createFunction("1032");
        long revision = program.getModificationNumber();
        var answer = new ClassTool().execute(Map.of("action", "get_info", "class_name", "x::Widget"), program);
        String output = text(answer);
        assertTrue(output.contains("Virtual Functions (2)"), output);
        assertTrue(output.contains("vtable[0] [vtable+0x0] @ 0000100c -> FUN_00001030"), output);
        assertTrue(output.contains("vtable[1] [vtable+0x4] @ 00001010 -> FUN_00001031"), output);
        assertFalse(output.contains("FUN_00001032"));
        assertEquals(revision, program.getModificationNumber());
    }

    @Test
    @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_RECOVERY_DIR", matches = ".+")
    void readsSavedCppFixtureWithBothAdjacentVtables() throws Exception {
        ghidra.util.classfinder.ClassSearcher.search(TaskMonitor.DUMMY);
        ghidra.framework.protocol.ghidra.Handler.registerHandler();
        var project = GhidraProject.openProject(System.getenv("GHIDRASSIST_RECOVERY_DIR"), "cpp_lab");
        try {
            Program cpp = project.openProgram("/", "cpp-moderate", true);
            Program stripped = project.openProgram("/", "cpp-moderate-stripped", true);
            String address = FunctionLookup.findByName(cpp, "billing::quote_tariff").getEntryPoint().toString();
            var prototype = new GetFunctionPrototypeTool();
            assertTrue(text(prototype.execute(Map.of("function", address), stripped)).contains("DEFAULT"));
            assertFalse(text(prototype.execute(Map.of("function", address), cpp)).contains("warning"));
            var variables = new VariablesTool(new ghidrassistmcp.decompiler.DecompilerService(p -> null));
            String parameters = text(variables.execute(Map.of("action", "list", "function_name", address), cpp));
            assertTrue(parameters.contains("plan (param 0)"), parameters);
            assertTrue(parameters.indexOf("plan (param 0)") < parameters.indexOf("units (param 1)"), parameters);
            String calls = text(new XrefsTool().execute(
                Map.of("function", "billing::quote_tariff", "direction", "from"), cpp));
            assertTrue(calls.contains("Indirect call sites"), calls);
            assertTrue(calls.contains("printf"), calls);
            for (String name : new String[] { "Linear", "Tiered" }) {
                var answer = new ClassTool().execute(
                    Map.of("action", "get_info", "class_name", "billing::" + name), cpp);
                String output = text(answer);
                assertTrue(output.contains("Virtual Functions (4)"), output);
                assertTrue(output.contains("vtable[0] [vtable+0x0]"), output);
                assertTrue(output.contains("vtable[1] [vtable+0x8]"), output);
                assertTrue(output.contains("-> billing::" + name + "::charge"), output);
                assertTrue(output.contains("-> billing::" + name + "::label"), output);
                assertTrue(output.contains("constructor"), output);
                assertTrue(output.contains(name.equals("Linear") ? " rate" : " limit"), output);
                assertFalse(output.contains(name.equals("Linear") ? "Tiered" : "Linear"), output);
            }
        } finally {
            project.close();
        }
    }

    @Test void rejectsMissingOrAmbiguousClasses() throws Exception {
        var tool = new ClassTool();
        var request = Map.<String, Object>of("action", "get_info", "class_name", "Widget");
        assertTrue(tool.execute(request, program).isError());
        builder.createClassNamespace("Widget", "x", SourceType.USER_DEFINED);
        builder.createClassNamespace("Widget", "y", SourceType.USER_DEFINED);
        assertTrue(tool.execute(request, program).isError());
        assertTrue(text(tool.execute(request, program)).contains("x::Widget"));
    }

    @Test void indirectDispatchReportsSitesWithoutInventingCalleesAndHonorsLimit() throws Exception {
        builder.setBytes("1030", "ff d0 ff 50 04 c3", true);
        builder.createFunction("1030");
        var tool = new XrefsTool();
        String sites = text(tool.execute(Map.of("function", "0x1030", "direction", "from"), program));
        assertTrue(sites.contains("Indirect call sites"), sites);
        assertTrue(sites.contains("00001030  CALL"), sites);
        assertTrue(sites.contains("00001032  CALL"), sites);
        assertFalse(sites.contains("No called functions"));
        String page = text(tool.execute(Map.of("function", "0x1030", "direction", "from", "limit", 1), program));
        assertFalse(page.contains("00001032"), page);
        assertTrue(page.contains("limited to 1"), page);
    }

    @Test void marksDefaultSignaturesAsUncertain() throws Exception {
        builder.setBytes("1030", "c3", true);
        builder.createFunction("1030");
        var answer = new GetFunctionPrototypeTool().execute(Map.of("function", "0x1030"), program);
        assertTrue(text(answer).contains("DEFAULT"), text(answer));
        assertTrue(text(answer).contains("list_function_variables"), text(answer));
    }

    @Test void listingAndAddressLookupPreserveQualifiedLabelsAndInteriorAddresses() {
        assertTrue(text(new ListDataTool().execute(Map.of(), program)).contains("(x::y)"));
        builder.createLabel("1002", "inside", "x");
        Map<?, ?> data = lookup("1002");
        assertEquals("data", data.get("kind"));
        assertEquals("x::inside", data.get("label"));
        assertEquals("x::y", data.get("data_label"));
        assertEquals("00001000", data.get("data_address"));
        assertEquals("dword", data.get("data_type"));
        assertEquals(4, data.get("length"));
        assertEquals("x::y", lookup("0x1000").get("label"));
    }

    @Test void addressLookupHandlesUndefinedBytesAndInstructions() throws Exception {
        builder.createLabel("1010", "pending", "x");
        assertEquals("x::pending", lookup("1010").get("label"));
        assertEquals("undefined", lookup("1010").get("kind"));
        assertNull(lookup("1011").get("label"));
        builder.setBytes("1020", "90 c3", true);
        assertEquals("instruction", lookup("1020").get("kind"));
        var tool = new GetDataVariableTool();
        assertTrue(tool.execute(Map.of("address", "not-an-address"), program).isError());
        assertTrue(tool.execute(Map.of("address", "12345678"), program).isError());
    }

    @Test void readsOnlyInstructionStartsInTheWindowWithoutDefiningCodeOrFunctions() throws Exception {
        builder.setBytes("1020", "6a 03 90 c3", true);
        var tool = new GetDisassemblyRangeTool();
        long revision = program.getModificationNumber();
        String result = text(tool.execute(Map.of("address", "1021", "length", 2), program));
        assertTrue(result.contains("00001022: NOP"), result);
        assertTrue(result.contains("Total instructions: 1"), result);
        assertFalse(result.contains("PUSH"));
        assertFalse(result.contains("RET"));
        assertEquals(revision, program.getModificationNumber());
        assertTrue(text(tool.execute(Map.of("address", "1000", "length", 4), program)).contains("Total instructions: 0"));
        assertTrue(tool.execute(Map.of("address", "12345678", "length", 4), program).isError());
        assertTrue(tool.execute(Map.of("address", "1000", "length", 65537), program).isError());
    }

    @Test void malformedStringCannotHideTheFollowingValidString() {
        var malformed = new DataStub() {
            @Override public boolean hasStringValue() { return true; }
            @Override public String getDefaultValueRepresentation() {
                throw new IllegalArgumentException("Start address must be less than or equal to end address");
            }
        };
        var readable = new DataStub() {
            @Override public boolean hasStringValue() { return true; }
            @Override public String getDefaultValueRepresentation() { return "L\"found\""; }
        };
        StringListing strings = new StringListing();
        assertNull(strings.representation(malformed));
        assertEquals("found", StringListing.text(strings.representation(readable)));
        StringBuilder result = new StringBuilder();
        strings.appendSkipped(result);
        assertTrue(result.toString().contains("Skipped 1"));
    }

    @Test void inlineAnalyzersRunInAProgramTransaction() throws Exception {
        var inTransaction = new AtomicBoolean();
        var analyzer = new AbstractAnalyzer("Transaction check", "Check the inline analyzer context", AnalyzerType.BYTE_ANALYZER) {
            @Override public boolean added(Program target, AddressSetView set, TaskMonitor monitor, MessageLog log) {
                inTransaction.set(target.getCurrentTransactionInfo() != null);
                return true;
            }
        };
        AnalysisUtils.getManager(program).scheduleOneTimeAnalysis(analyzer, program.getMemory());
        AnalysisUtils.runAnalysis(program, "changes", null, Map.of(), TaskMonitor.DUMMY);
        assertTrue(inTransaction.get(), "Inline analyzers must be able to write to the program");
    }

    @Test void onlySuccessfulWholeProgramAnalysisSetsTheAnalyzedFlag() throws Exception {
        // ProgramBuilder marks its synthetic program as analyzed by default.
        program.withTransaction("Prepare fresh analysis state", () ->
            program.getOptions(Program.PROGRAM_INFO).setBoolean(Program.ANALYZED_OPTION_NAME, false));
        var cancelled = new TaskMonitorAdapter(true);
        cancelled.cancel();
        assertThrows(CancelledException.class, () ->
            AnalysisUtils.runAnalysis(program, "full", null, Map.of(), cancelled));
        assertFalse(AnalysisUtils.isAnalyzed(program));

        var monitor = TaskMonitor.DUMMY;
        AnalysisUtils.runAnalysis(program, "changes", null, Map.of(), monitor);
        assertFalse(AnalysisUtils.isAnalyzed(program));
        AnalysisUtils.runAnalysis(program, "full", AnalysisUtils.parseRange(program, "1000", "1003"),
            Map.of(), monitor);
        assertFalse(AnalysisUtils.isAnalyzed(program));
        AnalysisUtils.runAnalysis(program, "full", null, Map.of(), monitor);
        assertTrue(AnalysisUtils.isAnalyzed(program));
    }

    @Test void validatesBaseBeforeChangingOrSavingProgram() throws Exception {
        ImportFileTool.applyBaseAddress(program, "0x4000");
        assertEquals(0x4000, program.getImageBase().getOffset());
        assertThrows(Exception.class, () -> ImportFileTool.applyBaseAddress(program, "broken"));
        assertEquals(0x4000, program.getImageBase().getOffset());
    }

    @Test void usesNativeImmediatePrefixForBothM68kReaders() throws Exception {
        var m68k = new ProgramBuilder("m68k", "68000:BE:32:default");
        try {
            m68k.createMemory("code", "1000", 6);
            m68k.setBytes("1000", "50 10 51 10 4e 75", true);
            m68k.createFunction("1000");
            var p = m68k.getProgram();
            var instruction = p.getListing().getInstructionAt(m68k.addr("1000"));
            assertTrue(instruction.toString().contains("#"), instruction.toString());
            p.withTransaction("comment", () -> instruction.setComment(ghidra.program.model.listing.CommentType.EOL, "count"));
            var range = new GetDisassemblyRangeTool().execute(Map.of("address","1000","length",6),p);
            var fn = new GetCodeTool(null).execute(Map.of("function","1000","format","disassembly"),p);
            for (var r : java.util.List.of(range,fn)) {
                assertTrue(text(r).contains(instruction.toString() + " ; count"), text(r));
            }
        } finally { m68k.dispose(); }
    }

    @Test void previewExpandsInteriorByteAndClearPreservesMemoryLabelsAndComments() throws Exception {
        var clear = new ClearCodeUnitsTool();
        var addr = builder.addr("1000");
        var listing = program.getListing();
        var eol = ghidra.program.model.listing.CommentType.EOL;
        program.withTransaction("comment", () -> listing.setComment(addr, eol, "keep"));
        int original = program.getMemory().getInt(addr);
        long revision = program.getModificationNumber();
        var preview = clear.execute(Map.of("address","1002","length",1),program);
        assertFalse(Boolean.TRUE.equals(preview.isError()), text(preview));
        var data = (Map<?,?>)preview.structuredContent();
        assertEquals("00001000",data.get("start"));
        assertEquals("00001003",data.get("end"));
        assertEquals(1,data.get("data"));
        assertEquals(revision,program.getModificationNumber());
        assertTrue(clear.execute(Map.of("address","103f","length",2,"preview",false),program).isError());
        var result = clear.execute(Map.of("address","1002","length",1,"preview",false),program);
        assertFalse(Boolean.TRUE.equals(result.isError()),text(result));
        assertEquals("undefined",lookup("1000").get("kind"));
        assertEquals("x::y",lookup("1000").get("label"));
        assertEquals("keep",listing.getComment(eol,addr));
        assertEquals(original,program.getMemory().getInt(addr));
    }

    @Test void clearingInsideFunctionRequiresExplicitConsent() throws Exception {
        builder.setBytes("1020","90 c3",true);
        builder.createFunction("1020");
        var clear = new ClearCodeUnitsTool();
        var result = clear.execute(Map.of("address","1021","length",1,"preview",false),program);
        assertTrue(Boolean.TRUE.equals(result.isError()),text(result));
        assertEquals("instruction",lookup("1021").get("kind"));
        assertNotNull(program.getFunctionManager().getFunctionAt(builder.addr("1020")));
        result = clear.execute(Map.of("address","1021","length",1,"preview",false,"remove_functions",true),program);
        assertFalse(Boolean.TRUE.equals(result.isError()),text(result));
        assertNull(program.getFunctionManager().getFunctionAt(builder.addr("1020")));
        assertEquals("instruction",lookup("1020").get("kind"));
        assertEquals("undefined",lookup("1021").get("kind"));
    }

    @Test void defaultSourceOverrideAndManualProtectionWorkAcrossBatchAndSingleRenames() throws Exception {
        var backend = new ghidrassistmcp.GhidrAssistMCPBackend() {
            @Override public Program getCurrentProgram() { return program; }
        };
        try {
            backend.setAsyncExecutionEnabled(false);
            var addr = builder.addr("1010");
            var result = backend.callTool("rename_label",Map.of("address","1010","new_name","created"));
            assertFalse(Boolean.TRUE.equals(result.isError()),text(result));
            assertEquals(MutationPolicy.DEFAULT, result.meta().get("source_type"));
            assertEquals(MutationPolicy.DEFAULT, program.getSymbolTable().getPrimarySymbol(addr).getSource().name());
            backend.setMutationSource("USER_DEFINED");
            result = backend.callTool("rename_label",Map.of("address","1010","new_name","manual"));
            assertFalse(Boolean.TRUE.equals(result.isError()),text(result));
            assertEquals(SourceType.USER_DEFINED,program.getSymbolTable().getPrimarySymbol(addr).getSource());
            var batch = java.util.List.of(Map.of("target_type","data","identifier","1010","new_name","blocked"),
                Map.of("target_type","data","identifier","1011","new_name","allowed"));
            result = backend.callTool("rename_symbols_batch",Map.of("renames",batch,"source_type","ANALYSIS"));
            assertTrue(text(result).contains("\"failed\":1"),text(result));
            assertEquals("manual",lookup("1010").get("label"));
            assertEquals(SourceType.ANALYSIS,program.getSymbolTable().getPrimarySymbol(builder.addr("1011")).getSource());
            result = backend.callTool("rename_label",Map.of("address","1010","new_name","accepted",
                "source_type","ANALYSIS","overwrite_user_defined",true));
            assertFalse(Boolean.TRUE.equals(result.isError()),text(result));
            assertEquals(SourceType.ANALYSIS,program.getSymbolTable().getPrimarySymbol(addr).getSource());
        } finally { backend.shutdown(); }
    }

    @Test void sparseStructureCollapsesPaddingAndCanPageTheExpandedLayout() throws Exception {
        var record = new ghidra.program.model.data.StructureDataType("Sparse",4096);
        record.replaceAtOffset(0,DWordDataType.dataType,4,"first",null);
        record.replaceAtOffset(4092,DWordDataType.dataType,4,"last",null);
        program.withTransaction("Add sparse type", () -> {
            program.getDataTypeManager().addDataType(record,null);
        });
        var backend = new ghidrassistmcp.GhidrAssistMCPBackend() {
            @Override public Program getCurrentProgram() { return program; }
        };
        try {
            backend.setAsyncExecutionEnabled(false);
            var compact = backend.callTool("get_data_type",Map.of("name","Sparse"));
            String body = text(compact);
            assertTrue(body.contains("first") && body.contains("last"),body);
            assertTrue(body.contains("[4088] (gap)"),body);
            assertTrue(body.length() < 500);
            var first = backend.callTool("get_data_type",Map.of("name","Sparse","compact",false));
            var page = (Map<?,?>)first.structuredContent();
            assertEquals(true,page.get("truncated"));
            assertTrue(text(first).contains("first"));
            assertFalse(text(first).contains("last"));
            var second = backend.callTool("get_data_type",Map.of("name","Sparse","compact",false,
                "continuation",page.get("continuation")));
            assertTrue(text(second).contains("undefined"),text(second));
            assertNotEquals(text(first),text(second));
            var end = backend.callTool("get_data_type",Map.of("name","Sparse","compact",false,"start_line",4088));
            assertTrue(text(end).contains("last"),text(end));
        } finally { backend.shutdown(); }
    }

    @Test void saveRejectsReadOnlyAndActiveTransaction() throws Exception {
        assertTrue(new SaveProgramTool(null,true).execute(Map.of(),program).isError());
        int tx = program.startTransaction("busy");
        try {
            var result = new SaveProgramTool().execute(Map.of(),program);
            assertTrue(result.isError());
            assertTrue(text(result).contains("active transaction"));
        } finally {program.endTransaction(tx,false);}
    }

    private Map<?, ?> lookup(String address) {
        var tool = new GetDataVariableTool();
        var result = tool.execute(Map.of("address", address), program);
        assertFalse(Boolean.TRUE.equals(result.isError()), text(result));
        var validation = McpJsonDefaults.getSchemaValidator().validate(tool.getOutputSchema(), result.structuredContent());
        assertTrue(validation.valid(), validation.errorMessage());
        return (Map<?, ?>) result.structuredContent();
    }

    private static String text(McpSchema.CallToolResult result) {
        return ((McpSchema.TextContent) result.content().getFirst()).text();
    }
}

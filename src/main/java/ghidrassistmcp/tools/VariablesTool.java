/*
 * Consolidated MCP tool for variable operations.
 * Replaces SetLocalVariableTypeTool and absorbs SetFunctionPrototypeTool.
 */
package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.SwingUtilities;

import ghidra.app.cmd.function.ApplyFunctionSignatureCmd;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.util.parser.FunctionSignatureParser;
import ghidra.framework.cmd.BackgroundCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.FunctionDefinitionDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.lang.CompilerSpec;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.ConsoleTaskMonitor;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.McpTool;
import ghidrassistmcp.decompiler.DecompilerService;
import ghidrassistmcp.decompiler.DecompilerSession;
import io.modelcontextprotocol.spec.McpSchema;

public class VariablesTool implements McpTool {

    private final DecompilerService decompilerService;
    private final PrototypeParser prototypeParser;
    private final SignatureCommandFactory signatureCommandFactory;

    public VariablesTool(DecompilerService decompilerService) {
        this(decompilerService,
            (program, prototype) -> new FunctionSignatureParser(program.getDataTypeManager(), null)
                .parse(null, prototype),
            (address, signature, source) -> new ApplyFunctionSignatureCmd(address, signature, source));
    }

    VariablesTool(DecompilerService decompilerService, PrototypeParser prototypeParser,
            SignatureCommandFactory signatureCommandFactory) {
        this.decompilerService = decompilerService;
        this.prototypeParser = prototypeParser;
        this.signatureCommandFactory = signatureCommandFactory;
    }

    @Override
    public boolean isReadOnly() { return false; }

    @Override
    public boolean isIdempotent() { return true; }

    @Override
    public boolean isLongRunning() { return true; }

    @Override
    public String getName() { return "variables"; }

    @Override
    public String getDescription() {
        return "Variable operations: list, rename local/global variables, retype local variables, or set_prototype for function signatures";
    }

    @Override
    public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object",
            Map.ofEntries(
                Map.entry("action", Map.of(
                    "type", "string",
                    "description", "Operation to perform",
                    "enum", List.of("list", "rename", "retype", "set_prototype")
                )),
                Map.entry("function_name", Map.of(
                    "type", "string",
                    "description", "Function name (required for list/rename/retype)"
                )),
                Map.entry("function_name_or_address", Map.of(
                    "type", "string",
                    "description", "Function name or address alias for local rename operations"
                )),
                Map.entry("variable_name", Map.of(
                    "type", "string",
                    "description", "Variable name (required for rename/retype)"
                )),
                Map.entry("var_name", Map.of(
                    "type", "string",
                    "description", "Alias for variable_name; for global rename this may be the current symbol name"
                )),
                Map.entry("new_name", Map.of(
                    "type", "string",
                    "description", "New name (required for rename)"
                )),
                Map.entry("scope", Map.of(
                    "type", "string",
                    "description", "Rename scope for action='rename': auto, local, or global",
                    "enum", List.of("auto", "local", "global")
                )),
                Map.entry("address_or_name", Map.of(
                    "type", "string",
                    "description", "Global/data symbol address or current name for scope='global'"
                )),
                Map.entry("data_type", Map.of(
                    "type", "string",
                    "description", "Data type string (required for retype)"
                )),
                Map.entry("function_address", Map.of(
                    "type", "string",
                    "description", "Function address (required for set_prototype)"
                )),
                Map.entry("prototype", Map.of(
                    "type", "string",
                    "description", "Function prototype/signature string (required for set_prototype)"
                ))
            ),
            List.of("action"), null, null, null);
    }

    @Override
    public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program currentProgram) {
        if (currentProgram == null) {
            return result("No program currently loaded");
        }
        String action = (String) arguments.get("action");
        if (action == null) return result("action is required");

        switch (action.toLowerCase()) {
            case "list": return executeList(arguments, currentProgram);
            case "rename": return executeRename(arguments, currentProgram);
            case "retype": return executeRetype(arguments, currentProgram);
            case "set_prototype": return executeSetPrototype(arguments, currentProgram);
            default: return result("Invalid action. Use 'list', 'rename', 'retype', or 'set_prototype'");
        }
    }

    private McpSchema.CallToolResult executeList(Map<String, Object> arguments, Program program) {
        String functionName = (String) arguments.get("function_name");
        if (functionName == null) return result("function_name is required for list");

        Function function = findFunction(program, functionName);
        if (function == null) return result("Function not found: " + functionName);

        try (DecompilerSession session = decompilerService.open(program)) {
            DecompileResults results = session.decompiler().decompileFunction(function,
                session.options().getDefaultTimeout(), TaskMonitor.DUMMY);
            if (!results.isValid()) return result("Decompilation failed: " + results.getErrorMessage());

            HighFunction hf = results.getHighFunction();
            if (hf == null) return result("Could not get high function");

            StringBuilder sb = new StringBuilder();
            sb.append("Variables in function: ").append(functionName).append("\n\n");

            List<HighSymbol> parameters = new ArrayList<>();
            List<HighSymbol> locals = new ArrayList<>();
            hf.getLocalSymbolMap().getSymbols().forEachRemaining(symbol ->
                (symbol.isParameter() ? parameters : locals).add(symbol));
            parameters.sort(Comparator.comparingInt(HighSymbol::getCategoryIndex));
            sb.append("## Parameters\n");
            for (HighSymbol symbol : parameters) {
                sb.append("  - ").append(typeName(symbol)).append(" ").append(symbol.getName())
                  .append(" (param ").append(symbol.getCategoryIndex()).append(")\n");
            }
            if (parameters.isEmpty()) sb.append("  (none)\n");

            sb.append("\n## Local Variables\n");
            for (HighSymbol symbol : locals) {
                sb.append("  - ").append(typeName(symbol)).append(" ").append(symbol.getName());
                if (symbol.getStorage() != null) sb.append(" (").append(symbol.getStorage()).append(")");
                sb.append("\n");
            }
            if (locals.isEmpty()) sb.append("  (none)\n");

            return result(sb.toString());
        }
    }

    private static String typeName(HighSymbol symbol) {
        HighVariable variable = symbol.getHighVariable();
        DataType type = variable == null ? null : variable.getDataType();
        if (type == null) type = symbol.getDataType();
        return type == null ? "unknown" : type.getName();
    }

    private McpSchema.CallToolResult executeRename(Map<String, Object> arguments, Program program) {
        String functionName = coalesce(arguments, "function_name_or_address", "function_name");
        String variableName = coalesce(arguments, "var_name", "variable_name");
        String newName = (String) arguments.get("new_name");
        String scope = coalesce(arguments, "scope");
        String addressOrName = coalesce(arguments, "address_or_name");

        if (newName == null) {
            return result("new_name is required for rename");
        }

        String normalizedScope = scope == null ? "auto" : scope.toLowerCase();
        if (!normalizedScope.equals("auto") && !normalizedScope.equals("local") && !normalizedScope.equals("global")) {
            return result("scope must be 'auto', 'local', or 'global'");
        }

        boolean localRequested =
            normalizedScope.equals("local") ||
            (normalizedScope.equals("auto") &&
                functionName != null && !functionName.isEmpty() &&
                variableName != null && !variableName.isEmpty() &&
                (addressOrName == null || addressOrName.isEmpty()));

        if (!localRequested) {
            String globalTarget = addressOrName != null ? addressOrName : variableName;
            if (globalTarget == null || globalTarget.isEmpty()) {
                return result("address_or_name or var_name/variable_name is required for global rename");
            }

            Map<String, Object> renameArgs = new HashMap<>(arguments);
            renameArgs.put("target_type", "data");
            renameArgs.put("identifier", globalTarget);
            renameArgs.put("new_name", newName);
            return result(RenameSymbolCore.renameOne(renameArgs, program, decompilerService).message);
        }

        if (functionName == null || variableName == null) {
            return result("function_name_or_address and var_name/variable_name are required for local rename");
        }

        Function function = findFunction(program, functionName);
        if (function == null) return result("Function not found: " + functionName);

        try (DecompilerSession session = decompilerService.open(program)) {
            DecompileResults results = session.decompiler().decompileFunction(function,
                session.options().getDefaultTimeout(), TaskMonitor.DUMMY);
            if (!results.isValid()) return result("Decompilation failed");

            HighFunction hf = results.getHighFunction();
            if (hf == null) return result("Could not get high function");

            Iterator<HighSymbol> symbols = hf.getLocalSymbolMap().getSymbols();
            while (symbols.hasNext()) {
                HighSymbol sym = symbols.next();
                if (sym.getName().equals(variableName)) {
                    int txId = program.startTransaction("Rename Variable");
                    try {
                        var policy = MutationPolicy.from(arguments);
                        policy.check(sym.getSymbol());
                        if (sym.isParameter()) policy.checkSignature(function);
                        ghidra.program.model.pcode.HighFunctionDBUtil.updateDBVariable(
                            sym, newName, null, policy.source());
                        program.endTransaction(txId, true);
                        return result("Renamed '" + variableName + "' to '" + newName + "' in " + functionName);
                    } catch (Exception e) {
                        program.endTransaction(txId, false);
                        return result("Error renaming: " + e.getMessage());
                    }
                }
            }
            return result("Variable '" + variableName + "' not found in " + functionName);
        }
    }

    private McpSchema.CallToolResult executeRetype(Map<String, Object> arguments, Program program) {
        String functionName = (String) arguments.get("function_name");
        String variableName = (String) arguments.get("variable_name");
        String dataTypeName = (String) arguments.get("data_type");
        if (functionName == null || variableName == null || dataTypeName == null) {
            return result("function_name, variable_name, and data_type are required for retype");
        }

        Function function = findFunction(program, functionName);
        if (function == null) return result("Function not found: " + functionName);

        DataTypeManager dtm = program.getDataTypeManager();
        DataType dataType = dtm.getDataType("/" + dataTypeName);
        if (dataType == null) dataType = dtm.getDataType(dataTypeName);
        if (dataType == null) return result("Data type not found: " + dataTypeName);

        try (DecompilerSession session = decompilerService.open(program)) {
            DecompileResults results = session.decompiler().decompileFunction(function,
                session.options().getDefaultTimeout(), TaskMonitor.DUMMY);
            if (!results.isValid()) return result("Decompilation failed");

            HighFunction hf = results.getHighFunction();
            if (hf == null) return result("Could not get high function");

            Iterator<HighSymbol> symbols = hf.getLocalSymbolMap().getSymbols();
            while (symbols.hasNext()) {
                HighSymbol sym = symbols.next();
                if (sym.getName().equals(variableName)) {
                    int txId = program.startTransaction("Retype Variable");
                    try {
                        var policy = MutationPolicy.from(arguments);
                        policy.check(sym.getSymbol());
                        if (sym.isParameter()) policy.checkSignature(function);
                        ghidra.program.model.pcode.HighFunctionDBUtil.updateDBVariable(
                            sym, null, dataType, policy.source());
                        program.endTransaction(txId, true);
                        return result("Retyped '" + variableName + "' to " + dataType.getName() + " in " + functionName);
                    } catch (Exception e) {
                        program.endTransaction(txId, false);
                        return result("Error retyping: " + e.getMessage());
                    }
                }
            }
            return result("Variable '" + variableName + "' not found in " + functionName);
        }
    }

    private McpSchema.CallToolResult executeSetPrototype(Map<String, Object> arguments, Program program) {
        String functionAddrStr = (String) arguments.get("function_address");
        String prototype = (String) arguments.get("prototype");
        if (functionAddrStr == null || prototype == null) {
            return result("function_address and prototype are required for set_prototype");
        }

        final StringBuilder errorMessage = new StringBuilder();
        final AtomicBoolean success = new AtomicBoolean(false);

        try {
            SwingUtilities.invokeAndWait(() -> {
                Address addr = program.getAddressFactory().getAddress(functionAddrStr);
                if (addr == null) { errorMessage.append("Invalid address: " + functionAddrStr); return; }

                Function func = program.getFunctionManager().getFunctionAt(addr);
                if (func == null) { errorMessage.append("No function at: " + functionAddrStr); return; }

                int txId = program.startTransaction("Set function prototype");
                try {
                    CompilerSpec compiler = program.getCompilerSpec();
                    PrototypeCallingConvention.Declaration declaration =
                        PrototypeCallingConvention.extract(compiler, prototype);
                    FunctionDefinitionDataType sig = prototypeParser.parse(program, declaration.prototype());
                    if (sig == null) { errorMessage.append("Failed to parse prototype"); return; }
                    sig.setCallingConvention(PrototypeCallingConvention.resolve(compiler,
                        func.getCallingConventionName(), declaration.callingConvention()));

                    var policy = MutationPolicy.from(arguments);
                    policy.checkSignature(func);
                    if (!func.getName().equals(sig.getName())) policy.check(func.getSymbol());
                    BackgroundCommand<Program> cmd = signatureCommandFactory.create(addr, sig, policy.source());
                    if (cmd.applyTo(program, new ConsoleTaskMonitor())) {
                        success.set(true);
                    } else {
                        errorMessage.append("Command failed: " + cmd.getStatusMsg());
                    }
                } catch (Exception e) {
                    errorMessage.append("Error: " + e.getMessage());
                } finally {
                    program.endTransaction(txId, success.get());
                }
            });
        } catch (Exception e) {
            return result("Failed on Swing thread: " + e.getMessage());
        }

        return McpSchema.CallToolResult.builder().addTextContent(success.get() ?
            "Successfully set function prototype: " + prototype :
            "Failed: " + errorMessage.toString()).isError(!success.get()).build();
    }

    @FunctionalInterface
    interface PrototypeParser {
        FunctionDefinitionDataType parse(Program program, String prototype) throws Exception;
    }

    @FunctionalInterface
    interface SignatureCommandFactory {
        BackgroundCommand<Program> create(Address address, FunctionDefinitionDataType signature, SourceType source);
    }

    private Function findFunction(Program program, String name) {
        // Try as address first
        try {
            Address addr = program.getAddressFactory().getAddress(name);
            if (addr != null) {
                Function f = program.getFunctionManager().getFunctionAt(addr);
                if (f != null) return f;
            }
        } catch (Exception e) { /* not an address */ }

        return FunctionLookup.findByName(program, name);
    }

    private static String coalesce(Map<String, Object> arguments, String... keys) {
        for (String key : keys) {
            Object value = arguments.get(key);
            if (value instanceof String str && !str.isEmpty()) {
                return str;
            }
        }
        return null;
    }

    private static McpSchema.CallToolResult result(String text) {
        return McpSchema.CallToolResult.builder().addTextContent(text).build();
    }
}

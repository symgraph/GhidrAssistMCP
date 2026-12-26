package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.GhidrAssistMCPBackend;
import ghidrassistmcp.McpTool;
import ghidrassistmcp.decompiler.DecompilerSession;
import ghidrassistmcp.tasks.McpTask;
import ghidrassistmcp.tasks.McpTaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/** Shared request handling for read-only recovery tools. All analysis state is request-local. */
abstract class RecoveryTool implements McpTool {
    private static final ObjectMapper JSON = new ObjectMapper();
    static final Map<String, String> STRING = Map.of("type", "string");
    static final Map<String, String> INTEGER = Map.of("type", "integer");
    static final Map<String, String> OBJECT = Map.of("type", "object");
    static final Map<String, Object> ROWS = Map.of("type", "array", "items", OBJECT);
    static final Map<String, Object> STRINGS = Map.of("type", "array", "items", STRING);

    @Override public boolean isIdempotent() { return true; }
    @Override public boolean isLongRunning() { return true; }
    @Override public boolean supportsRequestMonitoring() { return true; }

    protected abstract Map<String, Object> analyze(Map<String, Object> args, Program program,
        TaskMonitor monitor) throws Exception;

    @Override public final McpSchema.CallToolResult execute(Map<String, Object> args, Program program) {
        return executeMonitored(args, program, null, TaskMonitor.DUMMY);
    }

    @Override public final McpSchema.CallToolResult execute(Map<String, Object> args, Program program,
            GhidrAssistMCPBackend backend, McpTask task) {
        return executeMonitored(args, program, backend,
            task == null ? TaskMonitor.DUMMY : new McpTaskMonitor(task, 0, 100, getName()));
    }

    @Override public final McpSchema.CallToolResult executeMonitored(Map<String, Object> args, Program program,
            GhidrAssistMCPBackend backend, TaskMonitor monitor) {
        try {
            if (program == null) throw new IllegalArgumentException("No program currently loaded");
            monitor.checkCancelled();
            var result = analyze(args, program, monitor);
            monitor.checkCancelled();
            return McpSchema.CallToolResult.builder().structuredContent(result)
                .addTextContent(JSON.writeValueAsString(result)).build();
        } catch (Exception e) {
            String detail = e instanceof CancelledException ? "Cancelled" :
                e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return McpSchema.CallToolResult.builder().isError(true)
                .addTextContent(getName() + ": " + detail).build();
        }
    }

    static Map<String, Object> output(Map<String, Object> properties) {
        return Map.of("type", "object", "properties", properties,
            "required", List.copyOf(properties.keySet()), "additionalProperties", false);
    }

    static Map<String, Object> string(String description) {
        return Map.of("type", "string", "minLength", 1, "description", description);
    }

    static Map<String, Object> limit(int maximum, int fallback) {
        return Map.of("type", "integer", "minimum", 1, "maximum", maximum, "default", fallback);
    }

    static int bounded(Map<String, Object> args, String key, int fallback, int max) {
        if (!args.containsKey(key)) return fallback;
        if (args.get(key) instanceof Number n && n.doubleValue() == n.intValue() &&
                n.intValue() > 0 && n.intValue() <= max) return n.intValue();
        throw new IllegalArgumentException(key + " must be between 1 and " + max);
    }

    static String required(Map<String, Object> args, String key) {
        if (!(args.get(key) instanceof String s) || s.isBlank()) {
            throw new IllegalArgumentException(key + " is required");
        }
        return s;
    }

    static Address address(Program program, String input) {
        Address addr = program.getAddressFactory().getAddress(input.strip());
        if (addr == null || !program.getMemory().contains(addr)) {
            throw new IllegalArgumentException("Invalid or unmapped address: " + input);
        }
        return addr;
    }

    static Function function(Program program, Map<String, Object> args) {
        String identifier = required(args, "function");
        Function function = FunctionLookup.findByName(program, identifier);
        if (function == null) throw new IllegalArgumentException("Function not found: " + identifier);
        return function;
    }

    static DecompileResults decompile(DecompilerSession session, Function fn, TaskMonitor monitor)
            throws CancelledException {
        monitor.checkCancelled();
        var result = session.decompiler().decompileFunction(fn, session.options().getDefaultTimeout(), monitor);
        monitor.checkCancelled();
        if (result == null || !result.decompileCompleted() || result.getHighFunction() == null) {
            throw new IllegalArgumentException("Cannot decompile " + fn.getName(true) +
                (result == null ? "" : ": " + result.getErrorMessage()));
        }
        return result;
    }

    // Only direct CALL references whose high p-code agrees with the destination.
    @FunctionalInterface
    interface CallVisitor {
        void visit(Function caller, PcodeOpAST call);
    }

    static void callers(DecompilerSession session, Function fn, int limit, TaskMonitor monitor,
            List<String> warnings, CallVisitor visitor) throws CancelledException {
        Program program = fn.getProgram();
        var refs = program.getReferenceManager().getReferencesTo(fn.getEntryPoint());
        int remaining = limit;
        Function previous = null;
        DecompileResults result = null;
        for (var ref : refs) {
            monitor.checkCancelled();
            if (!ref.getReferenceType().isCall()) continue;
            if (remaining-- == 0) {
                warnings.add("Caller sample limited to " + limit + " call sites");
                break;
            }
            Function caller = program.getFunctionManager().getFunctionContaining(ref.getFromAddress());
            if (caller == null) continue;
            if (!caller.equals(previous)) {
                try {
                    result = decompile(session, caller, monitor);
                    previous = caller;
                } catch (IllegalArgumentException e) {
                    warnings.add(e.getMessage());
                    continue;
                }
            }
            var ops = result.getHighFunction().getPcodeOps(ref.getFromAddress());
            boolean found = false;
            while (ops.hasNext()) {
                var op = ops.next();
                if (op.getOpcode() == PcodeOp.CALL && op.getInput(0).getAddress().equals(fn.getEntryPoint())) {
                    visitor.visit(caller, op);
                    found = true;
                }
            }
            if (!found) warnings.add("No matching decompiled call at " + ref.getFromAddress());
        }
    }

    static Varnode unwrap(Varnode node) {
        for (int i = 0; i < 16 && node.getDef() != null; i++) {
            var op = node.getDef();
            if (op.getOpcode() != PcodeOp.COPY && op.getOpcode() != PcodeOp.CAST) break;
            node = op.getInput(0);
        }
        return node;
    }

    static List<Map<String, Object>> references(Program program, Address target) {
        List<Map<String, Object>> refs = new ArrayList<>();
        for (var ref : program.getReferenceManager().getReferencesTo(target)) {
            refs.add(Map.of("from", ref.getFromAddress().toString(), "type", ref.getReferenceType().toString()));
            if (refs.size() == 16) break;
        }
        return refs;
    }
}

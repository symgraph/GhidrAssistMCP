package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableStorage;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.decompiler.DecompilerService;
import io.modelcontextprotocol.spec.McpSchema;

/** Preserve three independent sources of signature evidence rather than committing estimates. */
final class CompareFunctionSignaturesTool extends RecoveryTool {
    private final DecompilerService service;
    CompareFunctionSignaturesTool(DecompilerService service) { this.service = service; }

    @Override public String getName() { return "compare_function_signatures"; }
    @Override public String getDescription() {
        return "Compare a stored function declaration, decompiler parameters and bounded direct caller " +
            "arguments. Identify possible specialization and ABI expansion. Preview parameter renames by storage key.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(
            "function", string("Function name or address"),
            "max_callers", limit(16, 4),
            "renames", Map.of("type", "object", "maxProperties", 64,
                "description", "Optional map from returned rename_preview key to proposed parameter name",
                "additionalProperties", Map.of("type", "string", "pattern", "^[a-zA-Z_][a-zA-Z_0-9]*$"))),
            List.of("function"), false, null, null);
    }
    @Override public Map<String, Object> getOutputSchema() {
        return output(Map.of("function", STRING, "entry", STRING, "stored", OBJECT, "decompiled", OBJECT,
            "calls", ROWS, "constant_arguments", ROWS, "rename_preview", ROWS, "warnings", STRINGS));
    }

    @Override protected Map<String, Object> analyze(Map<String, Object> args, Program p,
            TaskMonitor monitor) throws Exception {
        var fn = function(p, args);
        String entry = fn.getEntryPoint().toString();
        int limit = bounded(args, "max_callers", 4, 16);
        List<Map<String, Object>> stored = new ArrayList<>();
        List<Map<String, Object>> inferred = new ArrayList<>();
        List<Map<String, Object>> preview = new ArrayList<>();
        List<Map<String, Object>> calls = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        var renames = (Map<?, ?>) args.getOrDefault("renames", Map.of());
        var unused = new HashSet<>(renames.keySet());
        var nameCounts = new HashMap<String, Integer>();
        var constants = new TreeMap<Integer, Map<String, Integer>>();
        for (var param : fn.getParameters()) {
            stored.add(parameter(param.getOrdinal(), param.getName(), param.getDataType().getDisplayName(),
                param.getVariableStorage()));
        }
        if (fn.getSignatureSource() == ghidra.program.model.symbol.SourceType.DEFAULT) {
            warnings.add(GetFunctionPrototypeTool.DEFAULT_WARNING);
        }
        String estimate;
        try (var session = service.open(p)) {
            var result = decompile(session, fn, monitor);
            estimate = result.getDecompiledFunction().getSignature();
            var locals = result.getHighFunction().getLocalSymbolMap();
            locals.getSymbols().forEachRemaining(s -> {
                if (!s.isParameter()) nameCounts.merge(s.getName(), 1, Integer::sum);
            });
            for (int i = 0; i < locals.getNumParams(); i++) {
                var param = locals.getParamSymbol(i);
                var storage = param.getStorage();
                inferred.add(parameter(i, param.getName(), param.getDataType().getDisplayName(), storage));
                String key = entry + ":" + i + ":" + storage;
                Object proposed = renames.containsKey(key) ? renames.get(key) : param.getName();
                if (unused.remove(key) && (!(proposed instanceof String s) || !s.matches("[a-zA-Z_][a-zA-Z_0-9]*"))) {
                    throw new IllegalArgumentException("Invalid parameter name for " + key);
                }
                nameCounts.merge((String) proposed, 1, Integer::sum);
                preview.add(new LinkedHashMap<>(Map.of("key", key, "index", i, "storage", storage.toString(),
                    "current_name", param.getName(), "proposed_name", proposed)));
            }
            if (!unused.isEmpty()) throw new IllegalArgumentException("Unknown or stale rename keys: " + unused);
            for (var row : preview) {
                row.put("name_conflict", nameCounts.get(row.get("proposed_name")) > 1);
            }
            callers(session, fn, limit, monitor, warnings, (caller, op) -> {
                List<Map<String, Object>> arguments = new ArrayList<>();
                for (int i = 1; i < op.getNumInputs(); i++) {
                    Varnode node = op.getInput(i);
                    var argument = new LinkedHashMap<String, Object>();
                    argument.put("index", i - 1);
                    argument.put("size", node.getSize());
                    argument.put("varnode", node.toString());
                    if (node.getHigh() != null) {
                        argument.put("type", node.getHigh().getDataType().getDisplayName());
                        if (node.getHigh().getName() != null) argument.put("name", node.getHigh().getName());
                    }
                    Varnode value = unwrap(node);
                    if (value.isConstant()) {
                        String hex = "0x" + Long.toHexString(value.getOffset());
                        argument.put("constant", hex);
                        constants.computeIfAbsent(i - 1, k -> new TreeMap<>()).merge(hex, 1, Integer::sum);
                    }
                    arguments.add(argument);
                }
                calls.add(Map.of("caller", caller.getName(true), "address", op.getSeqnum().getTarget().toString(),
                    "arguments", arguments));
            });
        }
        var counts = new TreeSet<Integer>();
        counts.add(stored.size());
        counts.add(inferred.size());
        for (var call : calls) counts.add(((List<?>) call.get("arguments")).size());
        if (counts.size() > 1) warnings.add("Parameter counts disagree: " + counts +
            ". Check implicit arguments, specialization and ABI expansion.");
        if (java.util.stream.Stream.concat(stored.stream(), inferred.stream())
                .anyMatch(row -> Boolean.TRUE.equals(row.get("split_storage")))) {
            warnings.add("Split parameter storage observed. One source argument may span multiple ABI locations.");
        }
        List<Map<String, Object>> observations = new ArrayList<>();
        constants.forEach((index, values) -> {
            boolean repeated = calls.size() >= 2 && values.size() == 1 && values.containsValue(calls.size());
            observations.add(Map.of("index", index, "counts", values, "possible_specialization", repeated));
        });
        return Map.of("function", fn.getName(true), "entry", entry,
            "stored", Map.of("declaration", fn.getSignature().getPrototypeString(),
                "source", fn.getSignatureSource().name(), "calling_convention", String.valueOf(fn.getCallingConventionName()),
                "parameters", stored),
            "decompiled", Map.of("declaration", estimate, "parameters", inferred),
            "calls", calls, "constant_arguments", observations, "rename_preview", preview, "warnings", warnings);
    }

    private static Map<String, Object> parameter(int index, String name, String type, VariableStorage storage) {
        return Map.of("index", index, "name", name, "type", type, "storage", storage.toString(),
            "split_storage", storage.getVarnodes().length > 1);
    }
}

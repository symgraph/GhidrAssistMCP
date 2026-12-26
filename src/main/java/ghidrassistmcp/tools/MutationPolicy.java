package ghidrassistmcp.tools;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

/** Immutable per-call policy, including work transferred to Swing and batch workers. */
public record MutationPolicy(SourceType source, boolean overwrite) {
    public static final List<String> SOURCES = Arrays.stream(SourceType.values()).map(Enum::name)
        .filter(Set.of("AI", "USER_DEFINED", "ANALYSIS")::contains).toList();
    public static final String DEFAULT = SOURCES.contains("AI") ? "AI" : "ANALYSIS";
    public static boolean supports(String name) {
        return switch (name) {
            case "rename_function", "rename_label", "rename_global_variable", "rename_local_variable",
                "rename_symbols_batch", "create_function", "create_data_variable", "set_function_prototype",
                "set_local_variable_type", "infer_structure_from_variable" -> true;
            default -> false;
        };
    }
    public static void describe(Map<String,Object> properties) {
        properties.put("source_type", Map.of("type", "string", "enum", SOURCES,
            "description", "Provenance for newly written symbols or signatures. Defaults to the server setting."));
        properties.put("overwrite_user_defined", Map.of("type", "boolean", "default", false,
            "description", "Explicitly allow replacing existing manually defined symbols or signatures."));
    }
    static MutationPolicy from(Map<String,Object> args) {
        String source = (String) args.getOrDefault("source_type", DEFAULT);
        if (!SOURCES.contains(source)) throw new IllegalArgumentException("Unsupported source_type: " + source);
        return new MutationPolicy(SourceType.valueOf(source), Boolean.TRUE.equals(args.get("overwrite_user_defined")));
    }
    void check(Symbol symbol) {
        if (!overwrite && symbol != null && symbol.getSource() == SourceType.USER_DEFINED) {
            throw new IllegalArgumentException("Protected user-defined symbol " + symbol.getName(true) +
                ". Set overwrite_user_defined=true to replace it.");
        }
    }
    void checkSignature(Function fn) {
        if (overwrite) return;
        if (fn.getSignatureSource() == SourceType.USER_DEFINED) {
            throw new IllegalArgumentException("Protected user-defined signature. Set overwrite_user_defined=true to replace it.");
        }
        var parameters = fn.getParameters();
        if (parameters != null) for (var parameter : parameters) check(parameter.getSymbol());
    }
}

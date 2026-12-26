package ghidrassistmcp.tools;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidrassistmcp.McpTool;
import io.modelcontextprotocol.spec.McpSchema;

/** Read a function declaration without confusing it with a byte fingerprint. */
public final class GetFunctionPrototypeTool implements McpTool {
    static final String DEFAULT_WARNING = "Default database signature. Parameters and return type may be unknown. " +
        "Check list_function_variables and get_pseudocode for decompiler estimates.";

    @Override public String getName() { return "get_function_prototype"; }
    @Override public String getLegacyName() { return "analyze_function"; }
    @Override public boolean isCacheable() { return true; }
    @Override public boolean isIdempotent() { return true; }
    @Override public String getDescription() {
        return "Read the stored C declaration and signature source. DEFAULT signatures can omit parameters. Use list_function_variables for decompiler estimates.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of("function", Map.of("type", "string",
            "description", "Function name, qualified name, entry address, or address inside its body")),
            List.of("function"), false, null, null);
    }
    @Override public Map<String, Object> getOutputSchema() {
        return Map.of("type", "object", "properties", Map.of("name", Map.of("type", "string"), "address", Map.of("type", "string"),
                "prototype", Map.of("type", "string"), "calling_convention", Map.of("type", "string"),
                "return_type", Map.of("type", "string"),
                "signature_source", Map.of("type", "string"),
                "warning", Map.of("type", "string"),
                "parameter_count", Map.of("type", "integer", "minimum", 0)),
            "required", List.of("name", "address", "prototype", "calling_convention", "return_type", "parameter_count", "signature_source"), "additionalProperties", false);
    }
    @Override public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program program) {
        if (program == null) return error("No program currently loaded");
        if (!(arguments.get("function") instanceof String identifier) || identifier.isBlank()) {
            return error("Missing required parameter: function");
        }
        Function function = GetFunctionHashTool.resolve(program, identifier);
        if (function == null) return error("Function not found: " + identifier);
        try {
            String convention = function.getCallingConventionName();
            Map<String, Object> result = new LinkedHashMap<>(Map.of("name", function.getName(true),
                "address", function.getEntryPoint().toString(),
                "prototype", function.getSignature().getPrototypeString(),
                "calling_convention", convention == null ? "unknown" : convention,
                "return_type", function.getReturnType().getDisplayName(),
                "parameter_count", function.getParameterCount(),
                "signature_source", function.getSignatureSource().name()));
            if (function.getSignatureSource() == SourceType.DEFAULT) {
                result.put("warning", DEFAULT_WARNING);
            }
            return McpSchema.CallToolResult.builder().structuredContent(result)
                .addTextContent(new ObjectMapper().writeValueAsString(result)).build();
        } catch (Exception e) {
            return error("Error reading function prototype: " + e.getMessage());
        }
    }
    private static McpSchema.CallToolResult error(String text) {
        return McpSchema.CallToolResult.builder().isError(true).addTextContent(text).build();
    }
}

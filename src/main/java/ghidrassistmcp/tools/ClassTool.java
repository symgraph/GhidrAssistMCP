/*
 * MCP tool for class operations.
 * Consolidates list_classes, search_classes, and get_class_info.
 */
package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.GhidraClass;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.VariableUtilities;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolType;
import ghidrassistmcp.McpTool;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * MCP tool for class operations.
 * Consolidates list_classes, search_classes, and get_class_info.
 *
 * Actions:
 * - list: List all classes with optional pattern filtering and pagination
 * - get_info: Get detailed class information including methods, fields, vtables
 */
public class ClassTool implements McpTool {

    @Override
    public boolean isReadOnly() {
        return true;
    }

    @Override
    public boolean isLongRunning() {
        return true;
    }

    @Override
    public boolean isCacheable() {
        return true;
    }

    @Override
    public String getName() {
        return "classes";
    }

    @Override
    public String getDescription() {
        return "Class operations: list (with optional pattern filtering) or get_info for detailed class information";
    }

    @Override
    public McpSchema.JsonSchema getInputSchema() {
        Map<String, Object> props = new HashMap<>();
        props.put("action", Map.of(
            "type", "string",
            "description", "Class operation to perform",
            "enum", List.of("list", "get_info")
        ));
        props.put("class_name", new McpSchema.JsonSchema("string", null, null, null, null, null));
        props.put("pattern", new McpSchema.JsonSchema("string", null, null, null, null, null));
        props.put("case_sensitive", new McpSchema.JsonSchema("boolean", null, null, null, null, null));
        props.put("offset", new McpSchema.JsonSchema("integer", null, null, null, null, null));
        props.put("limit", new McpSchema.JsonSchema("integer", null, null, null, null, null));

        return new McpSchema.JsonSchema("object", props, List.of("action"), null, null, null);
    }

    @Override
    public McpSchema.CallToolResult execute(Map<String, Object> arguments, Program currentProgram) {
        if (currentProgram == null) {
            return McpSchema.CallToolResult.builder()
                .addTextContent("No program currently loaded")
                .build();
        }

        String action = (String) arguments.get("action");
        if (action == null || action.isEmpty()) {
            return McpSchema.CallToolResult.builder()
                .addTextContent("action parameter is required ('list' or 'get_info')")
                .build();
        }

        action = action.toLowerCase();

        switch (action) {
            case "list":
                return executeList(arguments, currentProgram);
            case "get_info":
                return executeGetInfo(arguments, currentProgram);
            default:
                return McpSchema.CallToolResult.builder()
                    .addTextContent("Invalid action. Use 'list' or 'get_info'")
                    .build();
        }
    }

    // ========== LIST ACTION ==========

    private McpSchema.CallToolResult executeList(Map<String, Object> arguments, Program currentProgram) {
        String pattern = (String) arguments.get("pattern");
        boolean caseSensitive = true;
        if (arguments.get("case_sensitive") instanceof Boolean) {
            caseSensitive = (Boolean) arguments.get("case_sensitive");
        }

        int offset = 0;
        int limit = 100;
        if (arguments.get("offset") instanceof Number) {
            offset = ((Number) arguments.get("offset")).intValue();
        }
        if (arguments.get("limit") instanceof Number) {
            limit = ((Number) arguments.get("limit")).intValue();
        }

        List<String> resultClasses = new ArrayList<>();
        String filter = pattern == null || pattern.isBlank() ? "" : pattern;
        String needle = caseSensitive ? filter : filter.toLowerCase(Locale.ROOT);
        var classes = currentProgram.getSymbolTable().getClassNamespaces();
        while (classes.hasNext()) {
            String name = classes.next().getName(true);
            if ((caseSensitive ? name : name.toLowerCase(Locale.ROOT)).contains(needle)) {
                resultClasses.add(name);
            }
        }

        Collections.sort(resultClasses);

        StringBuilder result = new StringBuilder();
        if (pattern != null && !pattern.trim().isEmpty()) {
            result.append("Classes matching pattern: \"").append(pattern).append("\"");
            result.append(" (case ").append(caseSensitive ? "sensitive" : "insensitive").append(")\n\n");
        } else {
            result.append("Classes in program:\n\n");
        }

        int totalCount = resultClasses.size();
        int count = 0;

        for (int i = offset; i < resultClasses.size() && count < limit; i++) {
            result.append("- ").append(resultClasses.get(i)).append("\n");
            count++;
        }

        if (totalCount == 0) {
            if (pattern != null && !pattern.trim().isEmpty()) {
                result.append("No classes found matching pattern: \"").append(pattern).append("\"");
            } else {
                result.append("No classes found in the program.");
            }
        } else {
            result.append("\nShowing ").append(count).append(" of ").append(totalCount);
            result.append(pattern != null && !pattern.trim().isEmpty() ? " matching classes" : " classes");
            if (offset > 0) {
                result.append(" (offset: ").append(offset).append(")");
            }
        }

        return McpSchema.CallToolResult.builder()
            .addTextContent(result.toString())
            .build();
    }

    private McpSchema.CallToolResult executeGetInfo(Map<String, Object> arguments, Program program) {
        if (!(arguments.get("class_name") instanceof String requested) || requested.isBlank()) {
            return error("class_name is required");
        }
        String name = requested.trim();
        List<GhidraClass> matches = new ArrayList<>();
        var classes = program.getSymbolTable().getClassNamespaces();
        while (classes.hasNext()) {
            GhidraClass candidate = classes.next();
            if (candidate.getName(true).equals(name)) {
                matches = List.of(candidate);
                break;
            }
            if (candidate.getName().equalsIgnoreCase(name) || candidate.getName(true).equalsIgnoreCase(name)) {
                matches.add(candidate);
            }
        }
        if (matches.size() > 1) {
            var exact = matches.stream().filter(c -> c.getName().equals(requested.trim())).toList();
            if (exact.size() == 1) matches = exact;
            else return error("Ambiguous class name. Use a qualified name: " +
                matches.stream().map(c -> c.getName(true)).sorted().toList());
        }

        List<String> methods = new ArrayList<>();
        List<String> fields = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        List<String> typeInfo = new ArrayList<>();
        Map<Address, Symbol> tables = new TreeMap<>();
        var symbols = program.getSymbolTable();
        if (!matches.isEmpty()) {
            GhidraClass cls = matches.getFirst();
            name = cls.getName(true);
            var structure = VariableUtilities.findExistingClassStruct(cls, program.getDataTypeManager());
            if (structure != null) {
                for (var component : structure.getDefinedComponents()) {
                    String field = component.getFieldName();
                    fields.add(String.format("+0x%x [%d] %s %s", component.getOffset(),
                        component.getLength(), component.getDataType().getDisplayName(),
                        field == null ? component.getDefaultFieldName() : field));
                }
            }
            for (Symbol symbol : symbols.getSymbols(cls)) {
                String member = symbol.getName();
                String lower = member.toLowerCase(Locale.ROOT);
                Address address = symbol.getAddress();
                if (symbol.getSymbolType() == SymbolType.FUNCTION) {
                    String kind = member.equals(cls.getName()) ? "constructor" :
                        member.startsWith("~") ? "destructor" : member.startsWith("operator") ? "operator" : "method";
                    Function method = program.getListing().getFunctionAt(address);
                    methods.add(kind + " " + (method == null ? member : method.getSignature().getPrototypeString())
                        + " @ " + address);
                } else if (symbol.getSymbolType() == SymbolType.LABEL) {
                    if (isTable(lower)) tables.put(address, symbol);
                    else if (lower.contains("typeinfo") || lower.contains("rtti") || lower.startsWith("_zti")) {
                        typeInfo.add(member + " @ " + address);
                    } else {
                        labels.add(member + " @ " + address);
                    }
                }
            }
        }
        // Some demanglers leave a single global label instead of a class namespace.
        for (String label : List.of("vtable for " + name, "vftable for " + name,
                name + "::vtable", name + "::vftable", "typeinfo for " + name, "typeinfo name for " + name)) {
            for (Symbol symbol : symbols.getSymbols(label, program.getGlobalNamespace())) {
                if (label.startsWith("typeinfo")) typeInfo.add(label + " @ " + symbol.getAddress());
                else tables.put(symbol.getAddress(), symbol);
            }
        }
        if (matches.isEmpty() && tables.isEmpty() && typeInfo.isEmpty()) {
            return error("Class not found: " + name);
        }

        List<String> vtables = new ArrayList<>();
        List<String> virtuals = new ArrayList<>();
        for (var entry : tables.entrySet()) {
            Address base = entry.getKey();
            List<Slot> slots = readTable(program, base, entry.getValue().getName());
            vtables.add(entry.getValue().getName() + " @ " + base +
                (slots.isEmpty() ? " (no resolved slots)" : " address point @ " + slots.getFirst().address()));
            for (int i = 0; i < slots.size(); i++) {
                Slot slot = slots.get(i);
                virtuals.add(String.format("%s vtable[%d] [vtable+0x%x] @ %s -> %s @ %s",
                    base, i, i * program.getDefaultPointerSize(), slot.address(),
                    slot.function().getName(true), slot.function().getEntryPoint()));
            }
        }
        StringBuilder result = new StringBuilder("Class: ").append(name).append("\n\n");
        Collections.sort(methods);
        Collections.sort(labels);
        Collections.sort(typeInfo);
        section(result, "Methods", methods);
        section(result, "Fields", fields);
        section(result, "Class labels", labels);
        section(result, "VTables", vtables);
        section(result, "Virtual Functions", virtuals);
        section(result, "Type Info", typeInfo);
        result.append("Total members found: ").append(methods.size() + fields.size() + labels.size() +
            vtables.size() + virtuals.size() + typeInfo.size());
        return McpSchema.CallToolResult.builder().addTextContent(result.toString()).build();
    }

    private static void section(StringBuilder result, String title, List<String> lines) {
        if (lines.isEmpty()) return;
        result.append(title).append(" (").append(lines.size()).append("):\n");
        for (String line : lines) result.append("  ").append(line).append('\n');
        result.append('\n');
    }

    private static boolean isTable(String lower) {
        return lower.contains("vtable") || lower.contains("vftable") ||
            lower.contains("vtbl") || lower.startsWith("_ztv");
    }

    private record Slot(Address address, Function function) {}

    // A Ghidra listing can represent the same table as an array, individual pointers,
    // or untyped bytes. A defined scalar at the header is not the table's extent.
    private static List<Slot> readTable(Program program, Address base, String label) {
        List<Slot> slots = new ArrayList<>();
        int width = program.getDefaultPointerSize();
        if (width != 4 && width != 8) return slots;
        var listing = program.getListing();
        var block = program.getMemory().getBlock(base);
        if (block == null) return slots;
        try {
            Address start = base;
            String lower = label.toLowerCase(Locale.ROOT);
            // Primary Itanium table: offset-to-top, RTTI pointer, then address point.
            // Do not skip a real first function in a headerless table.
            if ((lower.contains("vtable") || lower.startsWith("_ztv")) &&
                    rawPointer(program, base, width) == 0 &&
                    functionAtSlot(program, base.add(width), width) == null) {
                start = base.add(2L * width);
            }
            Data data = listing.getDefinedDataContaining(start);
            Address end = data != null && data.getBaseDataType() instanceof Array ?
                data.getMaxAddress() : block.getEnd();
            for (int i = 0; i < 256; i++) {
                Address address = start.add((long) i * width);
                if (address.add(width - 1).compareTo(end) > 0 || !block.contains(address)) break;
                if (i > 0) {
                    Symbol next = program.getSymbolTable().getPrimarySymbol(address);
                    if (next != null && isTable(next.getName().toLowerCase(Locale.ROOT))) break;
                }
                Function function = functionAtSlot(program, address, width);
                if (function == null) break;
                slots.add(new Slot(address, function));
            }
        } catch (MemoryAccessException | AddressOutOfBoundsException e) {
            // A truncated table may still have a valid prefix.
        }
        return slots;
    }

    private static Function functionAtSlot(Program program, Address slot, int width) throws MemoryAccessException {
        Data data = program.getListing().getDefinedDataAt(slot);
        if (data != null && data.getBaseDataType() instanceof Pointer && data.getValue() instanceof Address target) {
            return program.getListing().getFunctionAt(target);
        }
        long value = rawPointer(program, slot, width);
        if (value == 0) return null;
        Address target = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
        return program.getListing().getFunctionAt(target);
    }

    private static long rawPointer(Program program, Address address, int width) throws MemoryAccessException {
        return width == 4 ? Integer.toUnsignedLong(program.getMemory().getInt(address)) :
            program.getMemory().getLong(address);
    }

    private static McpSchema.CallToolResult error(String message) {
        return McpSchema.CallToolResult.builder().isError(true).addTextContent(message).build();
    }
}

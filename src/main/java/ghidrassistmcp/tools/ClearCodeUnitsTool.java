package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidrassistmcp.McpTool;
import io.modelcontextprotocol.spec.McpSchema;

/** Clear listing definitions without writing memory or resetting processor context. */
final class ClearCodeUnitsTool implements McpTool {
    @Override public String getName() { return "clear_code_units"; }
    @Override public boolean isReadOnly() { return false; }
    @Override public boolean isDestructive() { return true; }
    @Override public String getDescription() {
        return "Preview clearing whole instructions and data intersecting a byte range. Set preview=false to apply. " +
            "Overlapping functions require remove_functions=true, which deletes their entire definitions. Bytes are unchanged.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(
            "address", RecoveryTool.string("First byte in memory"),
            "length", Map.of("type", "integer", "minimum", 1, "maximum", 65536),
            "preview", Map.of("type", "boolean", "default", true),
            "remove_functions", Map.of("type", "boolean", "default", false)),
            List.of("address", "length"), false, null, null);
    }
    @Override public Map<String,Object> getOutputSchema() {
        return RecoveryTool.output(Map.of("preview", Map.of("type", "boolean"),
            "start", RecoveryTool.STRING, "end", RecoveryTool.STRING, "instructions", RecoveryTool.INTEGER,
            "data", RecoveryTool.INTEGER, "functions", RecoveryTool.ROWS, "functions_removed", RecoveryTool.INTEGER,
            "units", RecoveryTool.ROWS, "units_truncated", Map.of("type", "boolean")));
    }

    @Override public McpSchema.CallToolResult execute(Map<String,Object> args, Program p) {
        boolean preview = !Boolean.FALSE.equals(args.get("preview"));
        Integer tx = null;
        boolean commit = false;
        try {
            var start = RecoveryTool.address(p, RecoveryTool.required(args, "address"));
            if (!args.containsKey("length")) throw new IllegalArgumentException("length is required");
            var end = start.addNoWrap(RecoveryTool.bounded(args, "length", 1, 65536) - 1);
            if (!p.getMemory().contains(start, end)) throw new IllegalArgumentException("Unmapped range");
            if (!preview) tx = p.startTransaction("Clear listing definitions");
            var listing = p.getListing();
            start = listing.getCodeUnitContaining(start).getMinAddress();
            end = listing.getCodeUnitContaining(end).getMaxAddress();
            // Clearing a delay-slot instruction can also invalidate its branch.
            var first = listing.getInstructionAt(start);
            while (first != null && first.isInDelaySlot()) {
                first = first.getPrevious();
                if (first == null) throw new IllegalStateException("Incomplete delay-slot group");
                start = first.getMinAddress();
            }
            var last = listing.getInstructionContaining(end);
            while (last != null && last.getNext() != null && last.getNext().isInDelaySlot()) {
                last = last.getNext();
                end = last.getMaxAddress();
            }
            var range = new AddressSet(start, end);
            if (range.getNumAddresses() > 65536) throw new IllegalArgumentException("Expanded range exceeds 65536 bytes");
            var functions = new ArrayList<Function>();
            p.getFunctionManager().getFunctionsOverlapping(range).forEachRemaining(functions::add);
            if (functions.size() > 100) throw new IllegalArgumentException("More than 100 overlapping functions. Narrow the range.");
            var affected = functions.stream().map(f -> Map.of("name", f.getName(true),
                "entry", f.getEntryPoint().toString(), "size", f.getBody().getNumAddresses())).toList();
            int instructions = 0, data = 0;
            var units = new ArrayList<Map<String,Object>>();
            for (var instruction : listing.getInstructions(range, true)) {
                instructions++;
                if (units.size() < 100) units.add(Map.of("address", instruction.getAddress().toString(),
                    "length", instruction.getLength(), "instruction", instruction.toString()));
            }
            for (var item : listing.getDefinedData(range, true)) {
                data++;
                if (units.size() < 100) units.add(Map.of("address", item.getAddress().toString(),
                    "length", item.getLength(), "data_type", item.getDataType().getDisplayName()));
            }
            if (!preview) {
                if (!functions.isEmpty() && !Boolean.TRUE.equals(args.get("remove_functions"))) {
                    throw new IllegalArgumentException("Overlaps " + functions.size() +
                        " function(s). Review preview before setting remove_functions=true.");
                }
                for (var f : functions) {
                    if (!p.getFunctionManager().removeFunction(f.getEntryPoint())) {
                        throw new IllegalStateException("Could not remove function at " + f.getEntryPoint());
                    }
                }
                listing.clearCodeUnits(start, end, false);
                if (listing.getInstructions(range,true).hasNext() || listing.getDefinedData(range,true).hasNext()) {
                    throw new IllegalStateException("Definitions remain in range");
                }
            }
            var result = Map.of("preview", preview, "start", start.toString(), "end", end.toString(),
                "instructions", instructions, "data", data, "functions", affected,
                "functions_removed", preview ? 0 : functions.size(), "units", units,
                "units_truncated", instructions + data > units.size());
            var response = McpSchema.CallToolResult.builder().structuredContent(result)
                .addTextContent((preview ? "Preview " : "Cleared ") + start + " - " + end +
                    " (" + instructions + " instructions, " + data + " data items). Functions " + affected +
                    ". Units (first 100) " + units).build();
            commit = true;
            return response;
        } catch (Exception e) {
            return McpSchema.CallToolResult.builder().isError(true).addTextContent("Clear failed: " + e.getMessage()).build();
        } finally {
            if (tx != null) p.endTransaction(tx, commit);
        }
    }
}

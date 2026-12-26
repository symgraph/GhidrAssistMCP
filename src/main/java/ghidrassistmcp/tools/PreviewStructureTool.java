package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.decompiler.DecompilerService;
import io.modelcontextprotocol.spec.McpSchema;

/** Merge byte accesses only for pointers connected by a direct argument transfer. */
final class PreviewStructureTool extends RecoveryTool {
    private final DecompilerService service;
    PreviewStructureTool(DecompilerService service) { this.service = service; }

    @Override public String getName() { return "preview_structure"; }
    @Override public String getDescription() {
        return "Preview structure fields from a decompiler pointer variable and direct argument transfers. " +
            "Reports offsets, widths, conflicts, stride evidence and editable set_structure_field arguments.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(
            "function", string("Name or address of the function containing the pointer"),
            "variable_name", string("Exact decompiler parameter or local name"),
            "structure_name", string("Name for the proposal only, default Recovered"),
            "max_related", Map.of("type", "integer", "minimum", 0, "maximum", 8, "default", 4,
                "description", "Bound for one-hop caller and callee samples. Zero examines only the selected function.")),
            List.of("function", "variable_name"), false, null, null);
    }
    @Override public Map<String, Object> getOutputSchema() {
        return output(Map.of("function", STRING, "variable_name", STRING, "minimum_size", INTEGER,
            "fields", ROWS, "proposal", OBJECT, "strides", ROWS, "warnings", STRINGS));
    }

    private record Transfer(Function callee, int index, long offset) {}
    private static final class Field {
        final TreeSet<Integer> widths = new TreeSet<>();
        final Set<String> signs = new TreeSet<>();
        final List<Map<String, Object>> evidence = new ArrayList<>();
        boolean conflict;
    }
    private static final class Layout {
        final TreeMap<Long, Field> fields = new TreeMap<>();
        final List<Map<String, Object>> strides = new ArrayList<>();
        final List<String> warnings = new ArrayList<>();
        final List<Transfer> transfers = new ArrayList<>();
        Structure known;
    }

    @Override protected Map<String, Object> analyze(Map<String, Object> args, Program p,
            TaskMonitor monitor) throws Exception {
        var fn = function(p, args);
        String variable = required(args, "variable_name");
        String name = args.containsKey("structure_name") ? required(args, "structure_name") : "Recovered";
        int limit = ((Number) args.getOrDefault("max_related", 4)).intValue();
        if (limit < 0 || limit > 8) throw new IllegalArgumentException("max_related must be 0 to 8");
        Layout layout = new Layout();
        try (var session = service.open(p)) {
            var high = decompile(session, fn, monitor).getHighFunction();
            List<HighSymbol> matches = new ArrayList<>();
            high.getLocalSymbolMap().getSymbols().forEachRemaining(s -> {
                if (variable.equals(s.getName())) matches.add(s);
            });
            if (matches.size() != 1 || matches.getFirst().getHighVariable() == null) {
                throw new IllegalArgumentException("Expected one live decompiler variable named " + variable);
            }
            var symbol = matches.getFirst();
            if (symbol.getDataType() instanceof Pointer ptr && ptr.getDataType() instanceof Structure known) {
                layout.known = known;
                if (!known.isNotYetDefined()) layout.strides.add(Map.of("bytes", known.getLength(),
                    "source", "declared type", "type", known.getPathName()));
            }
            scan(layout, high, symbol.getHighVariable(), 0, "selected", monitor);
            int related = 0;
            for (var transfer : layout.transfers) {
                if (related == limit) break;
                related++;
                try {
                    var target = decompile(session, transfer.callee(), monitor).getHighFunction();
                    var locals = target.getLocalSymbolMap();
                    if (transfer.index() >= locals.getNumParams()) continue;
                    var param = locals.getParamSymbol(transfer.index());
                    if (param.getHighVariable() != null) {
                        scan(layout, target, param.getHighVariable(), transfer.offset(), "callee", monitor);
                    }
                } catch (IllegalArgumentException e) {
                    layout.warnings.add(e.getMessage());
                }
            }
            if (symbol.isParameter() && related < limit) {
                int slot = symbol.getCategoryIndex() + 1;
                callers(session, fn, limit - related, monitor, layout.warnings, (caller, call) -> {
                    if (call.getNumInputs() <= slot) return;
                    var actual = PointerExpression.trace(call.getInput(slot), null);
                    var base = actual.base().getHigh();
                    if (base == null || base.getSymbol() == null || base.getSymbol().isGlobal() ||
                            actual.index() != null || actual.base().isConstant()) return;
                    scan(layout, base.getHighFunction(), base, -actual.offset(), "caller", monitor);
                });
            }
        }
        if (layout.known != null) {
            // Address-taken fields (for example Rust's borrowed str) need not appear
            // as loads. Keep declared layout evidence distinct from observed accesses.
            for (var component : layout.known.getDefinedComponents()) {
                if (component.getLength() <= 0) continue;
                long offset = component.getOffset();
                if (!layout.fields.containsKey(offset) && layout.fields.size() >= 256) {
                    layout.warnings.add("Declared field limit reached");
                    break;
                }
                var field = layout.fields.computeIfAbsent(offset, k -> new Field());
                field.widths.add(component.getLength());
                field.conflict |= component.isBitFieldComponent();
                field.evidence.add(Map.of("origin", "declaration", "width", component.getLength(),
                    "type", component.getDataType().getDisplayName()));
            }
        }
        return summarize(layout, fn, variable, name);
    }

    private static void scan(Layout layout, HighFunction high, HighVariable base, long bias,
            String origin, TaskMonitor monitor) {
        var fn = high.getFunction();
        var ops = high.getPcodeOps();
        while (ops.hasNext() && !monitor.isCancelled()) {
            var op = ops.next();
            int code = op.getOpcode();
            if (code == PcodeOp.CALL && origin.equals("selected")) {
                Function callee = fn.getProgram().getFunctionManager().getFunctionAt(op.getInput(0).getAddress());
                if (callee == null || callee.isExternal() || callee.equals(fn)) continue;
                for (int i = 1; i < op.getNumInputs(); i++) {
                    var path = PointerExpression.trace(op.getInput(i), base);
                    if (path.base().getHigh() != base) continue;
                    Transfer transfer = new Transfer(callee, i - 1, path.offset());
                    if (layout.transfers.size() < 8 && !layout.transfers.contains(transfer)) layout.transfers.add(transfer);
                    recordStride(layout, path, op);
                }
                continue;
            }
            if (code != PcodeOp.LOAD && code != PcodeOp.STORE) continue;
            var path = PointerExpression.trace(op.getInput(1), base);
            if (path.base().getHigh() != base) continue;
            long offset = path.offset() + bias;
            if (offset < 0 || offset > 0x100000) continue;
            // A caller may unroll an array and pass &items[i]. Accesses to other
            // elements are outside the selected object, not extra fields in it.
            if (origin.equals("caller") && layout.known != null && offset >= layout.known.getLength()) continue;
            recordStride(layout, path, op);
            if (!layout.fields.containsKey(offset) && layout.fields.size() >= 256) {
                layout.warnings.add("Field limit reached in " + fn.getName(true));
                break;
            }
            var field = layout.fields.computeIfAbsent(offset, ignored -> new Field());
            Varnode value = code == PcodeOp.LOAD ? op.getOutput() : op.getInput(2);
            field.widths.add(value.getSize());
            Set<String> signs = new TreeSet<>();
            if (code == PcodeOp.LOAD) {
                value.getDescendants().forEachRemaining(use -> {
                    switch (use.getOpcode()) {
                        case PcodeOp.INT_SEXT, PcodeOp.INT_SLESS, PcodeOp.INT_SLESSEQUAL -> signs.add("signed");
                        case PcodeOp.INT_ZEXT, PcodeOp.INT_LESS, PcodeOp.INT_LESSEQUAL -> signs.add("unsigned");
                    }
                });
            }
            field.signs.addAll(signs);
            if (field.evidence.size() < 16) {
                field.evidence.add(Map.of("function", fn.getName(true), "origin", origin,
                    "address", op.getSeqnum().getTarget().toString(), "width", value.getSize(),
                    "access", code == PcodeOp.LOAD ? "read" : "write", "signedness", List.copyOf(signs)));
            }
        }
    }

    private static void recordStride(Layout layout, PointerExpression path, PcodeOp op) {
        if (path.stride() > 0 && layout.strides.size() < 32) {
            layout.strides.add(Map.of("bytes", path.stride(), "source", "scaled index",
                "address", op.getSeqnum().getTarget().toString()));
        }
    }

    private static Map<String, Object> summarize(Layout layout, Function fn, String variable, String name) {
        long size = 0;
        long furthest = -1;
        List<Map<String, Object>> fields = new ArrayList<>();
        List<Map<String, Object>> edits = new ArrayList<>();
        for (var entry : layout.fields.entrySet()) {
            long offset = entry.getKey();
            Field field = entry.getValue();
            if (offset < size) {
                layout.fields.get(furthest).conflict = true;
                field.conflict = true;
            }
            long end = offset + field.widths.getLast();
            if (end > size) {
                size = end;
                furthest = offset;
            }
        }
        for (var entry : layout.fields.entrySet()) {
            long offset = entry.getKey();
            Field field = entry.getValue();
            int width = field.widths.getFirst();
            boolean conflict = field.conflict || field.widths.size() > 1 || field.signs.size() > 1;
            String sign = field.signs.isEmpty() ? "unknown" : String.join("/", field.signs);
            String fieldName = "field_" + Long.toHexString(offset);
            String type = "undefined" + width;
            if (sign.equals("signed") || sign.equals("unsigned")) {
                String integer = switch (width) {
                    case 1 -> "char";
                    case 2 -> "short";
                    case 4 -> "int";
                    case 8 -> "long long";
                    default -> null;
                };
                if (integer != null) type = (sign.equals("unsigned") ? "unsigned " : "") + integer;
            }
            String declaredPath = null;
            if (layout.known != null && offset < layout.known.getLength()) {
                var member = layout.known.getComponentAt((int) offset);
                if (member != null && member.getLength() == width) {
                    if (member.getFieldName() != null) fieldName = member.getFieldName();
                    type = member.getDataType().getDisplayName();
                    declaredPath = member.getDataType().getPathName();
                }
            }
            fields.add(Map.of("offset", offset, "widths", List.copyOf(field.widths), "signedness", sign,
                "conflict", conflict, "evidence", field.evidence, "name", fieldName, "type", type));
            if (!conflict && (declaredPath != null || width <= 8)) {
                edits.add(Map.of("structure_name", name, "field_offset", offset, "field_name", fieldName,
                    "data_type", declaredPath == null ? type : declaredPath, "field_length", width));
            }
        }
        if (fields.isEmpty()) layout.warnings.add("No attributable pointer loads or stores");
        if (edits.size() < fields.size()) layout.warnings.add("Conflicting or wide fields excluded from proposal");
        if (layout.known != null) size = Math.max(size, layout.known.getLength());
        return Map.of("function", fn.getName(true), "variable_name", variable, "minimum_size", size,
            "fields", fields, "strides", layout.strides, "warnings", layout.warnings,
            "proposal", Map.of("name", name, "size", size, "fields", edits));
    }
}

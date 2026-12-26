package ghidrassistmcp.tools;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.decompiler.DecompilerService;
import io.modelcontextprotocol.spec.McpSchema;

/** Inspect absolute pointer tables without disassembling or defining any missing targets. */
final class InspectDispatchTableTool extends RecoveryTool {
    private static final List<String> ABIS = List.of("auto", "itanium", "plain", "go", "rust");
    private final DecompilerService service;
    InspectDispatchTableTool(DecompilerService service) { this.service = service; }

    @Override public String getName() { return "inspect_dispatch_table"; }
    @Override public String getDescription() {
        return "Inspect a C++ vtable, Go itab or Rust trait table by address or indirect call site. " +
            "Runtime-only bases yield displacement evidence. Supply both inputs to check a candidate table.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(
            "address", string("Table header address, or first callable slot for plain tables"),
            "call_site", string("Indirect call instruction address. Required when address is omitted."),
            "abi", Map.of("type", "string", "enum", ABIS, "default", "auto",
                "description", "itanium includes two header words. plain starts at a callable pointer."),
            "max_slots", limit(128, 32)), List.of(), false, null, null);
    }
    @Override public Map<String, Object> getOutputSchema() {
        return output(Map.of("pointer_size", INTEGER, "call_site", OBJECT, "tables", ROWS, "warnings", STRINGS));
    }

    @Override protected Map<String, Object> analyze(Map<String, Object> args, Program p, TaskMonitor monitor)
            throws Exception {
        String abi = (String) args.getOrDefault("abi", "auto");
        if (!ABIS.contains(abi)) throw new IllegalArgumentException("Unknown ABI: " + abi);
        int width = p.getDefaultPointerSize();
        if (width != 4 && width != 8) throw new IllegalArgumentException("Expected 32-bit or 64-bit pointers");
        int limit = bounded(args, "max_slots", 32, 128);
        var candidates = new LinkedHashMap<Address, String>();
        List<String> warnings = new ArrayList<>();
        var site = new LinkedHashMap<String, Object>();
        if (args.containsKey("address")) {
            candidates.put(address(p, required(args, "address")), "supplied address");
        }
        if (args.containsKey("call_site")) {
            Address pc = address(p, required(args, "call_site"));
            var fn = p.getFunctionManager().getFunctionContaining(pc);
            var inst = p.getListing().getInstructionAt(pc);
            if (fn == null || inst == null || !inst.getFlowType().isCall() || !inst.getFlowType().isComputed()) {
                throw new IllegalArgumentException("Expected an indirect call instruction inside a function");
            }
            site.put("address", pc.toString());
            site.put("instruction", inst.toString());
            try (var session = service.open(p)) {
                var ops = decompile(session, fn, monitor).getHighFunction().getPcodeOps(pc);
                while (ops.hasNext()) {
                    var call = ops.next();
                    if (call.getOpcode() != PcodeOp.CALLIND) continue;
                    var definition = unwrap(call.getInput(0)).getDef();
                    if (definition == null || definition.getOpcode() != PcodeOp.LOAD) break;
                    var slot = PointerExpression.trace(definition.getInput(1), null);
                    site.put("displacement", slot.offset());
                    site.put("base", slot.base().toString());
                    if (slot.index() != null) site.put("index_scale", slot.stride());
                    if (candidates.isEmpty()) resolveBases(p, slot, candidates);
                    break;
                }
            }
            if (!site.containsKey("displacement")) warnings.add("No high p-code slot load at this site");
            if (candidates.isEmpty()) warnings.add("Runtime-dependent base. Supply a candidate table address.");
        } else if (candidates.isEmpty()) {
            throw new IllegalArgumentException("Provide address or call_site");
        }
        List<Map<String, Object>> tables = new ArrayList<>();
        for (var candidate : candidates.entrySet()) {
            monitor.checkCancelled();
            try {
                tables.add(inspect(p, candidate.getKey(), candidate.getValue(), abi, width, limit, site));
            } catch (MemoryAccessException | AddressOutOfBoundsException | IllegalArgumentException e) {
                if (args.containsKey("address")) throw e;
                warnings.add("Rejected candidate " + candidate.getKey() + ": " + e.getMessage());
            }
        }
        return Map.of("pointer_size", width, "call_site", site, "tables", tables, "warnings", warnings);
    }

    private static void resolveBases(Program p, PointerExpression slot, Map<Address, String> candidates) {
        var def = slot.base().getDef();
        if (def == null || def.getOpcode() != PcodeOp.LOAD) {
            if (slot.base().isConstant()) {
                var target = mapped(p, slot.base().getOffset() + slot.offset());
                if (target != null) candidates.put(target, "absolute slot address");
            }
            return;
        }
        var path = PointerExpression.trace(def.getInput(1), null);
        if (!path.base().isConstant()) return;
        // Only enumerate a bounded index proved by a small bit mask. Do not scan
        // arbitrary neighboring words when a register's range is unknown.
        long mask = 0;
        if (path.index() != null) {
            var index = path.index().getDef();
            if (index == null || index.getOpcode() != PcodeOp.INT_AND || !index.getInput(1).isConstant()) return;
            mask = index.getInput(1).getOffset();
            if (mask < 0 || mask > 7) return;
        }
        for (int i = 0; i <= mask; i++) {
            if ((i & mask) != i) continue;
            Address source = mapped(p, path.base().getOffset() + path.offset() + i * path.stride());
            if (source == null) continue;
            try {
                Address table = mapped(p, word(p, source, p.getDefaultPointerSize()));
                if (table != null) candidates.putIfAbsent(table, "pointer loaded from " + source);
            } catch (MemoryAccessException | AddressOutOfBoundsException e) {
                // Ignore uninitialized data in a candidate set.
            }
        }
    }

    private static Map<String, Object> inspect(Program p, Address base, String evidence, String requested,
            int width, int limit, Map<String, Object> site) throws MemoryAccessException {
        var block = p.getMemory().getBlock(base);
        if (!block.isInitialized() || block.getEnd().subtract(base) < width - 1) {
            throw new IllegalArgumentException("Missing or incomplete table data at " + base);
        }
        String abi = requested;
        long first = word(p, base, width);
        long available = (block.getEnd().subtract(base) + 1) / width;
        long second = available >= 2 ? word(p, base.add(width), width) : 0;
        long third = available >= 3 ? word(p, base.add(2L * width), width) : 0;
        var symbol = p.getSymbolTable().getPrimarySymbol(base);
        String label = symbol == null ? "" : symbol.getName(true);
        if (abi.equals("auto")) {
            if (label.contains("itab") || (dataPointer(p, first) && dataPointer(p, second) &&
                    available > 3 && codePointer(p, word(p, base.add(3L * width), width)))) abi = "go";
            else if ((first == 0 || codePointer(p, first)) && validLayout(second, third) &&
                    available > 3 && codePointer(p, word(p, base.add(3L * width), width))) abi = "rust";
            else if (first == 0 && (second == 0 || dataPointer(p, second)) && codePointer(p, third)) abi = "itanium";
            else abi = "plain";
        }
        int headerSize = switch (abi) {
            case "itanium" -> 2 * width;
            case "rust", "go" -> 3 * width;
            default -> 0;
        };
        if (available <= headerSize / width) throw new IllegalArgumentException("Truncated " + abi + " table");
        Map<String, Object> header = switch (abi) {
            case "itanium" -> Map.of("offset_to_top", width == 4 ? (int) first : first, "rtti", hex(second));
            case "go" -> Map.of("interface_type", hex(first), "concrete_type", hex(second),
                "hash", Integer.toUnsignedLong(p.getMemory().getInt(base.add(2L * width))));
            case "rust" -> {
                if (!validLayout(second, third)) throw new IllegalArgumentException("Invalid size or alignment");
                yield Map.of("drop", hex(first), "size", second, "alignment", third);
            }
            default -> Map.of();
        };
        long displacement = site.get("displacement") instanceof Number n ? n.longValue() : -1;
        long relative = abi.equals("itanium") ? displacement : displacement - headerSize;
        var slots = new ArrayList<Map<String, Object>>();
        String stop = "slot limit";
        for (int i = 0; i < limit; i++) {
            int offset = headerSize + i * width;
            if (offset / width >= available) { stop = "end of block"; break; }
            Address slot = base.add(offset);
            var next = p.getSymbolTable().getPrimarySymbol(slot);
            if (i > 0 && next != null && !next.isDynamic() &&
                    next.getName().matches("(?i).*(vtbl|vftable|vtable|itab|_ZTV).*")) {
                stop = "next table symbol";
                break;
            }
            long value = word(p, slot, width);
            Address target = mapped(p, value);
            if (value == 0 || target == null || !codePointer(p, value)) {
                stop = "non-code pointer at " + slot;
                break;
            }
            var function = p.getFunctionManager().getFunctionAt(target);
            var row = new LinkedHashMap<String, Object>();
            row.put("index", i);
            row.put("offset", offset);
            row.put("address", slot.toString());
            row.put("target", target.toString());
            row.put("references", references(p, slot));
            row.put("status", function == null ? "unresolved_executable" : "function");
            if (function != null) row.put("function", function.getName(true));
            if (!site.isEmpty() && !site.containsKey("index_scale")) row.put("matches_displacement", relative == i * width);
            slots.add(row);
        }
        return Map.of("address", base.toString(), "label", label, "abi", abi,
            "evidence", evidence, "header", header, "references", references(p, base),
            "first_slot", base.add(headerSize).toString(), "slots", slots, "stop_reason", stop);
    }

    private static boolean validLayout(long size, long alignment) {
        return size >= 0 && alignment > 0 && (alignment & (alignment - 1)) == 0 && size % alignment == 0;
    }
    private static boolean codePointer(Program p, long value) {
        Address a = mapped(p, value);
        return a != null && (p.getMemory().getBlock(a).isExecute() || p.getFunctionManager().getFunctionAt(a) != null);
    }
    private static boolean dataPointer(Program p, long value) {
        Address a = mapped(p, value);
        return a != null && !p.getMemory().getBlock(a).isExecute();
    }
    private static Address mapped(Program p, long value) {
        if (value == 0) return null;
        try {
            Address a = p.getAddressFactory().getDefaultAddressSpace().getAddress(value);
            return p.getMemory().contains(a) ? a : null;
        } catch (AddressOutOfBoundsException e) {
            return null;
        }
    }
    private static long word(Program program, Address addr, int width) throws MemoryAccessException {
        return width == 4 ? Integer.toUnsignedLong(program.getMemory().getInt(addr)) : program.getMemory().getLong(addr);
    }
    private static String hex(long value) { return "0x" + Long.toHexString(value); }
}

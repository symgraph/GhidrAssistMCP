package ghidrassistmcp.tools;

import java.nio.CharBuffer;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.util.task.TaskMonitor;
import io.modelcontextprotocol.spec.McpSchema;

/** Exact encoded spans, including interiors of pooled or length-prefixed strings. */
final class SearchStringFragmentsTool extends RecoveryTool {
    @Override public String getName() { return "search_string_fragments"; }
    @Override public String getDescription() {
        return "Find literal encoded text in loaded initialized memory, including undefined and unterminated " +
            "strings. Report containing data, nearby references and possible length fields.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(
            "text", Map.of("type", "string", "minLength", 1, "maxLength", 4096),
            "encoding", Map.of("type", "string", "enum", List.of("UTF-8", "UTF-16LE", "UTF-16BE",
                "US-ASCII", "ISO-8859-1"), "default", "UTF-8"),
            "limit", limit(500, 50)), List.of("text"), false, null, null);
    }
    @Override public Map<String, Object> getOutputSchema() {
        return output(Map.of("encoding", STRING, "byte_length", INTEGER, "matches", ROWS,
            "truncated", Map.of("type", "boolean")));
    }

    @Override protected Map<String, Object> analyze(Map<String, Object> args, Program program,
            TaskMonitor monitor) throws Exception {
        if (!(args.get("text") instanceof String text) || text.isEmpty() || text.length() > 4096) {
            throw new IllegalArgumentException("Provide 1 to 4096 characters");
        }
        String encoding = (String) args.getOrDefault("encoding", "UTF-8");
        if (!List.of("UTF-8", "UTF-16LE", "UTF-16BE", "US-ASCII", "ISO-8859-1").contains(encoding)) {
            throw new IllegalArgumentException("Unsupported encoding");
        }
        var encoded = Charset.forName(encoding).newEncoder().encode(CharBuffer.wrap(text));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        int limit = bounded(args, "limit", 50, 500);
        List<Map<String, Object>> matches = new ArrayList<>();
        var memory = program.getMemory();
        boolean truncated = false;
        search: for (var range : memory.getLoadedAndInitializedAddressSet().getAddressRanges()) {
            Address cursor = range.getMinAddress();
            while (cursor != null && cursor.compareTo(range.getMaxAddress()) <= 0) {
                monitor.checkCancelled();
                Address hit = memory.findBytes(cursor, range.getMaxAddress(), bytes, null, true, monitor);
                if (hit == null) break;
                if (matches.size() == limit) {
                    truncated = true;
                    break search;
                }
                matches.add(describe(program, hit, bytes.length));
                cursor = hit.next(); // include overlapping fragments
            }
        }
        return Map.of("encoding", encoding, "byte_length", bytes.length,
            "matches", matches, "truncated", truncated);
    }

    private static Map<String, Object> describe(Program p, Address hit, int length) {
        var row = new LinkedHashMap<String, Object>();
        row.put("address", hit.toString());
        var block = p.getMemory().getBlock(hit);
        row.put("block", block.getName());
        var data = p.getListing().getDefinedDataContaining(hit);
        if (data != null) {
            row.put("object", Map.of("address", data.getMinAddress().toString(),
                "type", data.getDataType().getDisplayName(), "size", data.getLength(),
                "offset", hit.subtract(data.getMinAddress())));
        }
        List<Map<String, Object>> refs = new ArrayList<>();
        List<Map<String, Object>> lengths = new ArrayList<>();
        // Include references to the start of a large pooled object even when far away.
        var anchors = new java.util.LinkedHashSet<Address>();
        anchors.add(hit);
        if (data != null) anchors.add(data.getMinAddress());
        Address start = hit.subtract(Math.min(32, hit.subtract(block.getStart())));
        Address end = hit.add(Math.min(length - 1L, block.getEnd().subtract(hit)));
        var destinations = p.getReferenceManager().getReferenceDestinationIterator(
            new ghidra.program.model.address.AddressSet(start, end), true);
        while (destinations.hasNext() && anchors.size() < 32) anchors.add(destinations.next());
        int pointer = p.getDefaultPointerSize();
        for (Address anchor : anchors) {
            for (var ref : p.getReferenceManager().getReferencesTo(anchor)) {
                if (refs.size() >= 32) break;
                Address source = ref.getFromAddress();
                refs.add(Map.of("from", source.toString(), "to", anchor.toString(),
                    "fragment_offset", hit.subtract(anchor), "type", ref.getReferenceType().toString()));
                var sourceBlock = p.getMemory().getBlock(source);
                if (sourceBlock != null && !sourceBlock.isExecute() &&
                        sourceBlock.getEnd().subtract(source) >= 2L * pointer - 1 &&
                        (pointer == 4 || pointer == 8) && word(p.getMemory(), source, pointer) == anchor.getOffset()) {
                    long size = word(p.getMemory(), source.add(pointer), pointer);
                    long offset = hit.subtract(anchor);
                    if (offset >= 0 && size >= offset + length && size <= block.getEnd().subtract(anchor) + 1) {
                        lengths.add(Map.of("kind", "pointer_length", "address", source.add(pointer).toString(),
                            "value", size, "width", pointer));
                    }
                }
            }
        }
        for (int width : new int[] { 1, 2, 4, 8 }) {
            if (hit.subtract(block.getStart()) < width) continue;
            Address before = hit.subtract(width);
            if (word(p.getMemory(), before, width) == length) {
                lengths.add(Map.of("kind", "matching_byte_count", "address", before.toString(),
                    "value", length, "width", width));
            }
        }
        row.put("references", refs);
        row.put("possible_lengths", lengths);
        return row;
    }

    private static long word(Memory memory, Address address, int width) {
        try {
            return switch (width) {
                case 1 -> Byte.toUnsignedLong(memory.getByte(address));
                case 2 -> Short.toUnsignedLong(memory.getShort(address));
                case 4 -> Integer.toUnsignedLong(memory.getInt(address));
                default -> memory.getLong(address);
            };
        } catch (ghidra.program.model.mem.MemoryAccessException e) {
            return -1;
        }
    }
}

package ghidrassistmcp;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.CRC32;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;

/** Apply the same response limits on synchronous, cached and polled reads. No cursor cache. */
public record ReadBudget(int bytes, int lines, int items) {
    static final ObjectMapper JSON = new ObjectMapper();
    public static final int MAX_BYTES = 262144;
    public static final ReadBudget DEFAULT = new ReadBudget(32768, 300, 100);
    private static final Set<String> LINE_TOOLS = Set.of("get_pseudocode", "get_disassembly",
        "get_disassembly_range", "get_pcode", "get_data_type", "get_script_source");
    public ReadBudget {
        if (bytes < 1024 || bytes > MAX_BYTES || lines < 1 || lines > 100000 || items < 1 || items > 10000)
            throw new IllegalArgumentException("Invalid read limits");
    }

    static McpSchema.JsonSchema schema(McpTool tool, McpSchema.JsonSchema original) {
        if (!tool.isReadOnly() || original == null) return original;
        var props = new LinkedHashMap<String,Object>();
        if (original.properties() != null) props.putAll(original.properties());
        props.putIfAbsent("max_bytes", range(1024, MAX_BYTES, "Serialized result budget in bytes"));
        props.putIfAbsent("max_items", range(1, 10000, "Maximum array entries or listing rows on a page"));
        props.putIfAbsent("max_lines", range(1, 100000, "Maximum lines on a page"));
        if (LINE_TOOLS.contains(tool.getName())) props.put("start_line", range(1, Integer.MAX_VALUE, "First output line (1-based)"));
        props.put("continuation", Map.of("type","string", "maxLength",64,
            "description","Repeat the same request with the previous page token. For a background task use get_task_status."));
        return new McpSchema.JsonSchema(original.type(), props, original.required(), original.additionalProperties(),
            original.defs(), original.definitions());
    }
    private static Map<String,Object> range(int min, int max, String description) {
        return Map.of("type","integer","minimum",min,"maximum",max,"description",description);
    }

    static Map<String,Object> output(Map<String,Object> declared) {
        var page = Map.of("type","object", "required",List.of("page_kind","complete","truncated","continuation"),
            "properties",Map.of("page_kind",Map.of("enum",List.of("text","fields")),
                "complete",Map.of("type","boolean"), "truncated",Map.of("type","boolean"),
                "continuation",Map.of("type",List.of("string","null"))));
        return Map.of("type","object","anyOf",List.of(declared,page));
    }

    // Generic budget options are transport parameters, not delegate arguments.
    static Map<String,Object> inputs(McpTool tool, Map<String,Object> args) {
        if (!tool.isReadOnly()) return args;
        var copy = new LinkedHashMap<>(args);
        var nativeSchema = tool.getInputSchema();
        for (String key : List.of("max_lines","max_bytes","max_items","start_line","continuation")) {
            if (nativeSchema == null || nativeSchema.properties() == null || !nativeSchema.properties().containsKey(key))
                copy.remove(key);
        }
        return copy;
    }

    private int number(Map<String,Object> args, String key, int fallback) {
        return args.get(key) instanceof Number n ? n.intValue() : fallback;
    }
    McpSchema.CallToolResult apply(String name, Map<String,Object> args, McpSchema.CallToolResult result) {
        try {
            var cap = new ReadBudget("get_script_source".equals(name) ? bytes : number(args,"max_bytes",bytes),
                "get_pseudocode_batch".equals(name) ? lines : number(args,"max_lines",lines),
                number(args,"max_items",items));
            int first = LINE_TOOLS.contains(name) ? number(args,"start_line",1) : 1;
            return cap.page(name, first, (String)args.get("continuation"), result);
        } catch (Exception e) {
            return McpSchema.CallToolResult.builder().isError(true)
                .addTextContent("Cannot page result: " + e.getMessage()).build();
        }
    }

    private McpSchema.CallToolResult page(String name, int first, String token, McpSchema.CallToolResult result)
            throws Exception {
        byte[] encoded = JSON.writeValueAsBytes(result);
        var all = new StringBuilder();
        for (var part : result.content()) {
            if (!(part instanceof McpSchema.TextContent t)) {
                if (encoded.length <= bytes && token == null) return result;
                throw new IllegalArgumentException("Non-text result exceeds budget. Narrow the request.");
            }
            all.append(t.text());
        }
        String text = all.toString();
        int separator = text.indexOf("\n\n");
        int prefix = text.startsWith("[Context] ") && separator >= 0 ? separator + 2 : 0;
        String context = text.substring(0, prefix);
        text = text.substring(prefix);
        int rows = name.startsWith("list_") || name.startsWith("search_") || name.equals("get_data_type")
            || name.startsWith("get_xrefs_") || name.equals("get_callers") || name.equals("get_callees")
            || name.equals("get_structure_field_xrefs")
            ? Math.min(items,lines) : lines;
        JsonNode structured = result.structuredContent() == null ? null : JSON.valueToTree(result.structuredContent());
        if (first == 1 && token == null && encoded.length <= bytes && text.lines().limit(rows+1L).count() <= rows
                && (structured == null || !tooMany(structured))) return result;

        // A cursor only indexes a freshly computed response. Reject changes rather than skipping or repeating rows.
        var crc = new CRC32();
        crc.update(encoded);
        String id = Long.toHexString(crc.getValue()) + "-" + bytes + "-" + lines + "-" + items + "-";
        int offset = 0;
        if (token != null) {
            if (!token.startsWith(id)) throw new IllegalArgumentException("Stale continuation. Restart the read.");
            offset = Integer.parseInt(token.substring(id.length()));
            if (offset <= 0) throw new IllegalArgumentException("Invalid continuation");
        }
        boolean error = Boolean.TRUE.equals(result.isError());
        if (structured != null) {
            var fields = new ArrayList<Map<String,Object>>();
            split(structured, "", fields);
            int end = offset;
            long cost = 0;
            while (end < fields.size() && end-offset < items) {
                var value = fields.get(end).get("value");
                cost += value instanceof String s ? Math.max(1,s.lines().count()) : lineCount((JsonNode)value);
                if (cost > lines) break;
                end++;
            }
            while (end > offset) {
                var data = fields.subList(offset,end);
                var answer = response("fields", context, JSON.writeValueAsString(data), data, offset,
                    end == fields.size() ? null : id + end, error, result.meta());
                if (JSON.writeValueAsBytes(answer).length <= bytes) return answer;
                end = offset + (end-offset)/2;
            }
        } else {
            if (token == null) {
                for (int i=1; i<first; i++) {
                    offset = text.indexOf('\n', offset) + 1;
                    if (offset == 0 || offset == text.length()) throw new IllegalArgumentException("start_line exceeds result");
                }
            }
            int end = offset;
            for (int i=0; i<rows && end<text.length() && end-offset<bytes; i++) {
                int next = text.indexOf('\n', end);
                end = (int)Math.min((long)offset+bytes, next < 0 ? text.length() : next+1);
            }
            while (end > offset) {
                if (Character.isHighSurrogate(text.charAt(end-1))) end--;
                if (end == offset) break;
                var answer = response("text", context, text.substring(offset,end), null, offset,
                    end == text.length() ? null : id + end, error, result.meta());
                if (JSON.writeValueAsBytes(answer).length <= bytes) return answer;
                end = offset + (end-offset)/2;
            }
        }
        throw new IllegalArgumentException("Invalid continuation or budget too small. Increase max_bytes.");
    }

    private long lineCount(JsonNode node) {
        if (node.isTextual()) return Math.max(1,node.textValue().lines().limit(lines+1L).count());
        long count = 0;
        for (var child : node) {
            count += lineCount(child);
            if (count > lines) break;
        }
        return Math.max(1,count);
    }

    private boolean tooMany(JsonNode node) {
        if (node.isArray() && node.size() > items) return true;
        for (var child : node) if (tooMany(child)) return true;
        return false;
    }

    // Keep typed JSON values intact where possible. Large strings use lossless UTF-16 offsets.
    private void split(JsonNode node, String path, List<Map<String,Object>> out) throws Exception {
        int threshold = Math.max(64,(bytes-640)/4);
        if (!path.isEmpty() && !tooMany(node) && JSON.writeValueAsBytes(node).length <= threshold
                && lineCount(node) <= lines) {
            out.add(Map.of("path",path,"value",node));
        } else if (node.isContainerNode() && !node.isEmpty()) {
            if (node.isArray()) {
                for (int i=0; i<node.size(); i++) split(node.get(i),path+"/"+i,out);
            } else {
                var iter = node.fields();
                while (iter.hasNext()) {
                    var entry = iter.next();
                    split(entry.getValue(), path+"/"+entry.getKey().replace("~","~0").replace("/","~1"),out);
                }
            }
        } else if (node.isTextual() && !node.textValue().isEmpty()) {
            String value = node.textValue();
            for (int i=0; i<value.length();) {
                int end = (int)Math.min(value.length(),(long)i+threshold/6);
                int count = 0;
                for (int j=i; j<end; j++) if (value.charAt(j)=='\n' && ++count==lines) { end=j+1; break; }
                if (Character.isHighSurrogate(value.charAt(end-1)) && end>i+1) end--;
                out.add(Map.of("path",path,"offset",i,"value",value.substring(i,end)));
                i=end;
            }
        } else out.add(Map.of("path",path,"value",node));
    }

    private McpSchema.CallToolResult response(String kind, String context, String body, Object fields,
            int offset, String next, boolean error, Map<String,Object> meta) {
        var page = new LinkedHashMap<String,Object>();
        page.put("page_kind",kind);
        page.put("offset",offset);
        page.put("continuation",next);
        page.put("complete",next==null);
        page.put("truncated",next!=null);
        if (fields != null) page.put("fields",fields);
        return McpSchema.CallToolResult.builder().isError(error).meta(meta).structuredContent(page)
            .addTextContent(context + (next==null ? "[Final page]" : "[Truncated. continuation="+next+"]") + "\n" + body).build();
    }
}

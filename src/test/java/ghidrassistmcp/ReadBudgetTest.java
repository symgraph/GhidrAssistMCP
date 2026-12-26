package ghidrassistmcp;

import static org.junit.jupiter.api.Assertions.*;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.LinkedHashMap;
import org.junit.jupiter.api.Test;
import io.modelcontextprotocol.spec.McpSchema;

class ReadBudgetTest {
    private static String text(McpSchema.CallToolResult r) {
        return ((McpSchema.TextContent) r.content().getFirst()).text();
    }

    @Test void unicodeEscapingAndLongLinesRespectSerializedBudgetAndReassembleExactly() throws Exception {
        String original = ("表😀\t\\\"".repeat(480) + "\n").repeat(2);
        var raw = McpSchema.CallToolResult.builder().addTextContent(original).build();
        var args = new LinkedHashMap<String,Object>();
        args.put("max_bytes",1024);
        var restored = new StringBuilder();
        for (int i=0;i<100;i++) {
            var r = ReadBudget.DEFAULT.apply("get_pseudocode",args,raw);
            assertFalse(Boolean.TRUE.equals(r.isError()), text(r));
            assertTrue(ReadBudget.JSON.writeValueAsBytes(r).length <= 1024);
            String body = text(r).split("\n",2)[1];
            assertFalse(Character.isHighSurrogate(body.charAt(body.length()-1)));
            restored.append(body);
            var page = (Map<?,?>)r.structuredContent();
            if (page.get("continuation")==null) {
                assertEquals(true,page.get("complete"));
                break;
            }
            assertEquals(true,page.get("truncated"));
            args.put("continuation",page.get("continuation"));
        }
        assertEquals(original,restored.toString());
    }

    @Test void structuredPagesPreserveFieldsAndRejectStaleContinuations() throws Exception {
        var raw = McpSchema.CallToolResult.builder().addTextContent("items")
            .structuredContent(Map.of("results", List.of(1,2,3,4,5))).build();
        var args = new LinkedHashMap<String,Object>();
        args.put("max_items",2);
        var values = new ArrayList<Integer>();
        for (int i=0;i<3;i++) {
            var result = ReadBudget.DEFAULT.apply("search_string_fragments",args,raw);
            var page = ReadBudget.JSON.valueToTree(result.structuredContent());
            assertTrue(page.get("fields").size() <= 2);
            for (var field:page.get("fields")) {
                assertEquals("/results/"+values.size(),field.get("path").asText());
                values.add(field.get("value").asInt());
            }
            if (page.get("complete").asBoolean()) break;
            args.put("continuation",page.get("continuation").asText());
        }
        assertEquals(List.of(1,2,3,4,5),values);
        var changed = McpSchema.CallToolResult.builder().addTextContent("updated").build();
        assertTrue(ReadBudget.DEFAULT.apply("search_string_fragments",args,changed).isError());
    }

    @Test void asyncPollUsesOriginalLimitsAndContinuesWithoutResubmission() throws Exception {
        var backend = new GhidrAssistMCPBackend();
        try {
            var task = backend.getTaskManager().submitTask("get_pseudocode",Map.of("max_lines",1,"start_line",2),
                ignored -> McpSchema.CallToolResult.builder().addTextContent("zero\none\ntwo\n").build());
            assertTrue(task.awaitCompletion(2000));
            var response = backend.callTool("get_task_status",Map.of("task_id",task.getTaskId()));
            assertTrue(text(response).endsWith("\none\n"),text(response));
            var page = (Map<?,?>)response.structuredContent();
            var next = backend.callTool("get_task_status",Map.of("task_id",task.getTaskId(),
                "continuation",page.get("continuation")));
            assertTrue(text(next).endsWith("\ntwo\n"),text(next));
            assertEquals(true,((Map<?,?>)next.structuredContent()).get("complete"));
            assertTrue(backend.callTool("get_task_status",Map.of("task_id",task.getTaskId(),
                "max_bytes",262145)).isError());
        } finally { backend.shutdown(); }
    }

    @Test void smallResultsAreUntouchedAndSettingsCannotExceedCeiling() {
        var raw = McpSchema.CallToolResult.builder().addTextContent("small").build();
        assertSame(raw,ReadBudget.DEFAULT.apply("get_pseudocode",Map.of(),raw));
        assertThrows(IllegalArgumentException.class, () -> new ReadBudget(262145,3,1));
        assertTrue(ReadBudget.DEFAULT.apply("get_pseudocode",Map.of("start_line",2),raw).isError());
    }
}

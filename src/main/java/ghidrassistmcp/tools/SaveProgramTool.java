package ghidrassistmcp.tools;

import java.util.List;
import java.util.Map;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.McpTool;
import io.modelcontextprotocol.spec.McpSchema;

/** An exclusive checkpoint. Only a waiting headless launcher supplies a finish callback. */
public final class SaveProgramTool implements McpTool {
    private final Runnable finish;
    private final boolean readOnly;
    public SaveProgramTool() { this(null, false); }
    public SaveProgramTool(Runnable finish, boolean readOnly) {
        this.finish = finish;
        this.readOnly = readOnly;
    }

    @Override public String getName() { return finish == null ? "save_program" : "finish_session"; }
    @Override public boolean isReadOnly() { return false; }
    @Override public boolean isOpenWorld() { return true; }
    @Override public boolean isIdempotent() { return finish == null; }
    @Override public boolean isProjectLifecycleOperation() { return true; }
    @Override public String getDescription() {
        return finish == null ? "Save the selected writable program in place without closing it. A first import needs launcher finalization."
            : "Save and end this waiting headless session. For a new import the launcher handles persistence after exit. Check its save report.";
    }
    @Override public McpSchema.JsonSchema getInputSchema() {
        return new McpSchema.JsonSchema("object", Map.of(), List.of(), false, null, null);
    }
    @Override public Map<String,Object> getOutputSchema() {
        var flag = Map.of("type", "boolean");
        return RecoveryTool.output(Map.of("program", RecoveryTool.STRING, "changed_before", flag,
            "saved", flag, "finish_requested", flag, "status", RecoveryTool.STRING));
    }
    @Override public McpSchema.CallToolResult execute(Map<String,Object> args, Program p) {
        boolean locked = false;
        try {
            if (readOnly) throw new IllegalStateException("Read-only launcher. Saving is disabled.");
            if (p == null || p.isClosed()) throw new IllegalStateException("Program is not open");
            if (p.getCurrentTransactionInfo() != null || p.isLocked() || !p.lock("GhidrAssistMCP save")) {
                throw new IllegalStateException("Program is busy or has an active transaction");
            }
            locked = true;
            var file = p.getDomainFile();
            boolean changed = p.isChanged() || file.isChanged();
            String status;
            if (file.getParent() == null && !file.canSave()) {
                if (finish == null) throw new IllegalStateException(
                    "No writable project file yet. For an initial headless import use finish_session and verify the launcher save report.");
                status = "launcher_pending";
            } else {
                if (file.isBusy() || file.isReadOnly() || !file.canSave() || !p.canSave()) {
                    throw new IllegalStateException("Program file is busy, read-only or cannot be saved");
                }
                if (changed) file.save(TaskMonitor.DUMMY);
                if (p.isChanged() || file.isChanged()) throw new IllegalStateException("Program remains changed after save");
                status = changed ? "saved" : "unchanged";
            }
            var result = Map.of("program", file.getPathname(), "changed_before", changed, "saved", status.equals("saved"),
                "finish_requested", finish != null, "status", status);
            if (finish != null) finish.run();
            return McpSchema.CallToolResult.builder().structuredContent(result)
                .addTextContent(file.getPathname() + " " + status + (finish == null ? "" : ". Session finish requested.") +
                    (status.equals("launcher_pending") ? " Persistence unconfirmed. Check the launcher save report." : "")).build();
        } catch (Exception e) {
            return McpSchema.CallToolResult.builder().isError(true).addTextContent(getName() + " failed: " + e.getMessage()).build();
        } finally {
            if (locked) p.unlock();
        }
    }
}

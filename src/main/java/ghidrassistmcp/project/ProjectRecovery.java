package ghidrassistmcp.project;

import java.lang.reflect.Field;

import ghidra.app.plugin.core.misc.RecoverySnapshotMgrPlugin;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.Project;
import ghidra.util.Msg;

/** Reconcile a missed recovery-listener close before Ghidra announces the next project. */
public final class ProjectRecovery {
    private ProjectRecovery() { }

    /** Called on the EDT by both the application plugin and the MCP project controller. */
    public static void reconcile(FrontEndTool frontEnd, Project active) {
        if (active == null || active.isClosed() || frontEnd.getProjectManager().getActiveProject() != active) {
            return;
        }
        for (var plugin : frontEnd.getManagedPlugins()) {
            if (plugin instanceof RecoverySnapshotMgrPlugin snapshots) {
                synchronized (snapshots) {
                    Project previous = trackedProject(snapshots);
                    if (previous != null && previous != active && previous.isClosed()) {
                        // Use the stock callbacks to stop the old timer and transfer file listeners.
                        snapshots.projectClosed(previous);
                        snapshots.projectOpened(active);
                        Msg.info(ProjectRecovery.class, "Reattached recovery snapshots to " + active.getProjectLocator());
                    }
                }
            }
        }
    }

    private static Project trackedProject(RecoverySnapshotMgrPlugin snapshots) {
        // Ghidra 12.x has no public accessor. Read only the identity needed to establish that
        // the stale project really closed. A healthy or unrecognized host keeps its own lifecycle.
        try {
            Field field = RecoverySnapshotMgrPlugin.class.getDeclaredField("currentProject");
            if (field.trySetAccessible() && field.get(snapshots) instanceof Project project) return project;
        } catch (ReflectiveOperationException | SecurityException e) {
            Msg.debug(ProjectRecovery.class, "Cannot inspect Ghidra's recovery snapshot project", e);
        }
        return null;
    }
}

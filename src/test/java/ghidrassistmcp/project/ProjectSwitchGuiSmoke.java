package ghidrassistmcp.project;

import java.awt.Component;
import java.io.File;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import docking.DefaultActionContext;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.misc.RecoverySnapshotMgrPlugin;
import ghidra.app.services.ProgramManager;
import ghidra.framework.Application;
import ghidra.framework.GhidraApplicationConfiguration;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.preferences.Preferences;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.LanguageID;
import ghidra.program.model.listing.Program;
import ghidra.program.util.DefaultLanguageService;
import ghidra.program.util.GhidraProgramUtilities;
import ghidra.util.ConsoleErrorDisplay;
import ghidra.util.ErrorLogger;
import ghidra.util.Msg;
import ghidra.util.SystemUtilities;
import ghidra.util.task.TaskMonitor;
import ghidrassistmcp.GhidrAssistMCPApplicationPlugin;

/** Runs in a separate JVM with disposable Ghidra settings and projects. */
public final class ProjectSwitchGuiSmoke {
    private static final class Manager extends DefaultProjectManager { }

    public static void main(String[] args) {
        try {
            run(new File(args[0]), args[1]);
            System.exit(0);
        } catch (Throwable t) {
            t.printStackTrace();
            System.exit(1);
        }
    }

    private static void run(File install, String directory) throws Exception {
        var config = new GhidraApplicationConfiguration();
        config.setShowSplashScreen(false);
        Application.initializeApplication(new GhidraApplicationLayout(install), config);
        Preferences.setProperty("GhidrAssistMCP.Server Enabled", "false");
        var front = SystemUtilities.runSwingNow(() -> new FrontEndTool(new Manager()));
        AtomicReference<String> dialog = new AtomicReference<>();
        Msg.setErrorDisplay(new ConsoleErrorDisplay() {
            @Override public void displayErrorMessage(ErrorLogger logger, Object origin, Component parent,
                    String title, Object message, Throwable cause) {
                dialog.set(title + ": " + message + " " + cause);
                super.displayErrorMessage(logger, origin, parent, title, message, cause);
            }
        });
        SystemUtilities.runSwingNow(() -> {
            try {
                for (var type : List.of(RecoverySnapshotMgrPlugin.class, GhidrAssistMCPApplicationPlugin.class)) {
                    if (front.getManagedPlugins().stream().noneMatch(type::isInstance)) front.addPlugin(type.getName());
                }
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });

        var controller = new GhidraProjectController(() -> front);
        controller.createProject(directory, "first");
        ProjectLocator first = front.getProject().getProjectLocator();
        controller.closeProject(true, false);
        controller.createProject(directory, "second");
        Project previous = front.getProject();
        // Older clients closed the domain project and detached the frontend without
        // sending projectClosed. The real File > Reopen action used to display an assertion.
        SystemUtilities.runSwingNow(() -> {
            previous.close();
            front.setActiveProject(null);
        });
        reopen(front, first, dialog);

        Project project = front.getProject();
        Object consumer = new Object();
        var language = DefaultLanguageService.getLanguageService().getLanguage(new LanguageID("x86:LE:32:default"));
        Program program = new ProgramDB("fixture", language, language.getDefaultCompilerSpec(), consumer);
        try {
            GhidraProgramUtilities.markProgramAnalyzed(program);
            DomainFile file = project.getProjectData().getRootFolder().createFile("fixture", program, TaskMonitor.DUMMY);
            var browser = SystemUtilities.runSwingNow(() -> project.getToolServices().launchTool("CodeBrowser", List.of(file)));
            if (browser == null || browser.getService(ProgramManager.class).getCurrentProgram() != program) {
                throw new AssertionError("CodeBrowser did not open the fixture");
            }
            program.withTransaction("Unsaved fixture edit", () ->
                program.getOptions(Program.PROGRAM_INFO).setString("Switch test", "saved"));
            SystemUtilities.runSwingNow(() -> browser.setConfigChanged(true));
        } finally {
            program.release(consumer);
        }
        var result = controller.openProject(directory, "second", false, true);
        if (!"second".equals(result.get("name")) || !Integer.valueOf(1).equals(result.get("saved_files"))) {
            throw new AssertionError(result);
        }

        // Switch back through Ghidra with a different project already displayed.
        reopen(front, first, dialog);
        var file = front.getProject().getProjectData().getFile("/fixture");
        var saved = (Program) file.getDomainObject(consumer, false, false, TaskMonitor.DUMMY);
        try {
            if (!"saved".equals(saved.getOptions(Program.PROGRAM_INFO).getString("Switch test", null))) {
                throw new AssertionError("Source program edit did not survive the switch");
            }
        } finally {
            saved.release(consumer);
        }
    }

    private static void reopen(FrontEndTool front, ProjectLocator target, AtomicReference<String> dialog)
            throws ReflectiveOperationException {
        var tracked = RecoverySnapshotMgrPlugin.class.getDeclaredField("currentProject");
        tracked.setAccessible(true);
        SystemUtilities.runSwingNow(() -> {
            var action = front.getDockingActionsByOwnerName("FrontEndPlugin").stream()
                .filter(a -> a.getName().equals(target.toString())).findFirst().orElseThrow();
            action.actionPerformed(new DefaultActionContext());
            if (dialog.get() != null) throw new AssertionError(dialog.get());
            if (!target.equals(front.getProject().getProjectLocator())) throw new AssertionError("Wrong active project");
        });
        var snapshots = front.getManagedPlugins().stream().filter(RecoverySnapshotMgrPlugin.class::isInstance)
            .findFirst().orElseThrow();
        synchronized (snapshots) {
            if (tracked.get(snapshots) != front.getProject()) throw new AssertionError("Recovery tracks the wrong project");
        }
    }
}

package ghidrassistmcp.project;

import java.util.Map;

/** Application project lifecycle independent of MCP transport and CodeBrowser views. */
public interface ProjectController {
    Map<String, Object> createProject(String location, String name) throws Exception;
    default Map<String, Object> openProject(String location, String name, boolean restoreState) throws Exception {
        return openProject(location, name, restoreState, false);
    }
    Map<String, Object> openProject(String location, String name, boolean restoreState,
                                    boolean saveCurrent) throws Exception;
    Map<String, Object> saveProject() throws Exception;
    default Map<String, Object> closeProject(boolean save, boolean discardChanges) throws Exception {
        return closeProject(save, discardChanges, false);
    }
    Map<String, Object> closeProject(boolean save, boolean discardChanges, boolean saveToolConfigurations)
        throws Exception;
}

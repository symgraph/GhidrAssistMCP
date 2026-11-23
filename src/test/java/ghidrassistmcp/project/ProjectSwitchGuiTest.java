package ghidrassistmcp.project;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;

class ProjectSwitchGuiTest {
    @Test
    @EnabledIfEnvironmentVariable(named = "GHIDRASSIST_TEST_DISPLAY", matches = ".+")
    void nativeReopenRecoversAMissedCloseAndSwitchPreservesEdits(@TempDir Path temp) throws Exception {
        Path projects = Files.createDirectory(temp.resolve("projects"));
        Path log = temp.resolve("ghidra.log");
        var run = new ProcessBuilder(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
            "-Djava.system.class.loader=ghidra.GhidraClassLoader", "-Djava.awt.headless=false",
            "-Duser.home=" + Files.createDirectory(temp.resolve("home")),
            "-cp", System.getProperty("mcp.guiTestClasspath"), ProjectSwitchGuiSmoke.class.getName(),
            System.getProperty("mcp.testGhidraInstallDir"), projects.toString());
        run.environment().put("DISPLAY", System.getenv("GHIDRASSIST_TEST_DISPLAY"));
        run.environment().put("XDG_CONFIG_HOME", Files.createDirectory(temp.resolve("config")).toString());
        run.environment().put("XDG_CACHE_HOME", Files.createDirectory(temp.resolve("cache")).toString());
        Process process = run.redirectErrorStream(true).redirectOutput(log.toFile()).start();
        try {
            assertTrue(process.waitFor(90, TimeUnit.SECONDS), "Ghidra GUI timed out.\n" + Files.readString(log));
            assertEquals(0, process.exitValue(), Files.readString(log));
        } finally {
            process.destroyForcibly();
        }
    }
}

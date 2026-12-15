package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import static org.junit.Assert.assertTrue;

public class ShellStartCommandTest {

    private static final String HASH =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    @Test
    public void primaryStartUsesAppProcessAndTestClient() {
        String command = ShellStartCommand.start("/data/app/base.apk", HASH);
        assertTrue(command.contains("app_process -Djava.class.path=/data/local/tmp/zerowipe/shell.dex"));
        assertTrue(command.contains("mkdir -p /data/local/tmp/zerowipe"));
        assertTrue(command.contains("--nice-name=zerowipe_shell"));
        assertTrue(command.contains("com.tripartitus.zerowipe.shell.ServerMain"));
        assertTrue(command.contains("--clients=com.tripartitus.zerowipe.testclient"));
        assertTrue(command.contains("sha256sum"));
        assertTrue(command.contains(HASH));
    }

    @Test
    public void fallbackUsesSetsid() {
        String command = ShellStartCommand.fallback("/data/app/base.apk", HASH);
        assertTrue(command.contains("setsid sh -c"));
        assertTrue(command.contains("mkdir -p /data/local/tmp/zerowipe"));
        assertTrue(command.contains("app_process -Djava.class.path=/data/local/tmp/zerowipe/shell.dex"));
        assertTrue(!command.contains("exec /system/bin/cp"));
        assertTrue(command.contains("--clients=com.tripartitus.zerowipe.testclient"));
    }

    @Test
    public void clientListReachesTheServer() {
        String command = ShellStartCommand.start("/data/app/base.apk", HASH,
                "com.aistra.hail,com.tripartitus.zerowipe.testclient");
        assertTrue(command.contains("--clients=com.aistra.hail,com.tripartitus.zerowipe.testclient"));
        String unsafe = ShellStartCommand.start("/data/app/base.apk", HASH, "a; reboot");
        assertTrue(unsafe.contains("--clients=com.tripartitus.zerowipe.testclient"));
        assertTrue(!unsafe.contains("reboot"));
    }

    @Test
    public void logHasA200LineCapAndAClearCommand() {
        assertTrue(ShellStartCommand.logCommand().contains("tail -n 200"));
        assertTrue(ShellStartCommand.clearLogCommand().contains("LOG_CLEARED"));
        assertTrue(ShellStartCommand.clearLogCommand().contains("/data/local/tmp/zerowipe/server.log"));
    }

    @Test
    public void statusAndStopUseTheExactPidFile() {
        assertTrue(ShellStartCommand.statusCommand().contains("/data/local/tmp/zerowipe/server.state"));
        assertTrue(ShellStartCommand.stopCommand().contains("/data/local/tmp/zerowipe/server.pid"));
        assertTrue(ShellStartCommand.stopCommand().contains("kill \"$PID\""));
        assertTrue(ShellStartCommand.stopCommand().contains("killall") == false);
        assertTrue(ShellStartCommand.stopCommand().contains("STALE_PID"));
        assertTrue(ShellStartCommand.startLogCommand().contains("start.log"));
    }

    @Test
    public void lockPathIsTheDesignedPath() {
        assertTrue(ShizukuProtocol.LOCK_FILE.equals("/data/local/tmp/zerowipe/server.lock"));
        assertTrue(ShizukuProtocol.SERVER_VERSION == 12);
    }
}

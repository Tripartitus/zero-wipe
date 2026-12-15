package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class CommandPolicyTest {

    private static void allowed(String line) {
        CommandPolicy.Decision decision = CommandPolicy.checkLine(line);
        assertTrue("should allow: " + line + " (" + decision.reason + ")", decision.allowed);
    }

    private static void refused(String line, String reasonPart) {
        CommandPolicy.Decision decision = CommandPolicy.checkLine(line);
        assertFalse("should refuse: " + line, decision.allowed);
        assertTrue("reason for " + line + " was: " + decision.reason,
                decision.reason.contains(reasonPart));
    }

    @Test
    public void hailsFreezeAndUnfreezeFormsPass() {
        // The exact forms Hail and the test client use.
        allowed("pm disable-user --user 0 com.example.app");
        allowed("pm disable-user com.example.app");
        allowed("pm disable --user 0 com.example.app");
        allowed("pm enable com.example.app");
        allowed("pm enable --user 0 com.example.app");
        allowed("am force-stop com.example.app");
        allowed("am force-stop --user 0 com.example.app");
        allowed("pm suspend com.example.app");
        allowed("pm unsuspend com.example.app");
        allowed("pm suspend --user 0 com.example.app");
        allowed("pm unsuspend --user 0 com.example.app");
        allowed("pm hide com.example.app");
        allowed("pm unhide com.example.app");
        allowed("pm uninstall --user current com.example.app");
        allowed("pm install-existing --user current com.example.app");
    }

    @Test
    public void shortListPasses() {
        allowed("pm list packages");
        allowed("am get-current-user");
        allowed("cmd package list packages");
        allowed("id");
        allowed("echo hello");
        allowed("printenv");
        allowed("printenv PATH");
        allowed("cd /data/local/tmp");
        allowed("exit");
    }

    @Test
    public void quotedAndChainedLines() {
        allowed("echo \"hello world\"");
        allowed("echo 'a;b|c'");
        refused("pm list packages | grep hail", "not on the allowed list");
        refused("pm list packages | head -n 3", "not on the allowed list");
        allowed("pm list packages && id");
        allowed("pm list packages; id");
        allowed("pm list packages 2>/dev/null");
        allowed("echo hi > /data/local/tmp/out.txt");
        allowed("echo hi >> /data/local/tmp/out.txt");
        refused("pm list packages; reboot", "reboot");
        refused("pm list packages && reboot", "reboot");
        refused("echo 'unbalanced", "unbalanced quotes");
        refused("echo $(id)", "command substitution");
        refused("echo `id`", "command substitution");
    }

    @Test
    public void shDashCIsChecked() {
        allowed("sh -c 'pm disable-user --user 0 com.example.app'");
        allowed("sh -c \"am force-stop com.example.app\"");
        refused("sh -c 'rm -rf /data'", "rm is not allowed");
        refused("sh -c 'pm clear com.example.app'", "pm clear");
        refused("sh -c", "only sh -c");
        refused("sh -x id", "only sh -c");
    }

    @Test
    public void whitespaceAndEmptyLines() {
        allowed("");
        allowed("   ");
        allowed("\t");
        allowed("  pm disable-user --user 0 com.example.app  ");
        allowed("pm    list     packages");
    }

    @Test
    public void refusedWithNoOverride() {
        refused("pm clear com.example.app", "pm clear is not allowed");
        refused("reboot", "reboot and shutdown are not allowed");
        refused("reboot recovery", "reboot and shutdown are not allowed");
        refused("shutdown", "reboot and shutdown are not allowed");
        refused("rm -rf /data", "rm is not allowed");
        refused("rm -rf /data/local/tmp/x", "rm is not allowed");
        refused("mv /sdcard/a /sdcard/b", "mv is not allowed");
        refused("dd if=/dev/zero of=/dev/block/sda", "dd is not allowed");
        refused("mkfs.ext4 /dev/block/sda1", "formatting a file system");
        refused("svc wifi disable", "svc is not allowed");
        refused("su -c id", "su and magisk");
        refused("magisk --install", "su and magisk");
        refused("settings put secure lockscreen.disabled 1", "settings changes");
        refused("settings put global adb_enabled 1", "settings changes");
        refused("settings put system screen_brightness 10", "not on the allowed list");
        refused("echo hi > /sdcard/out.txt", "writing outside /data/local/tmp");
        refused("echo hi >> /data/local/tmp/../out.txt", "writing outside /data/local/tmp");
        refused("kill 1234", "not on the allowed list");
        refused("pkill zerowipe_shell", "shell server and ZeroWipe");
        refused("pm disable com.tripartitus.zerowipe", "shell server and ZeroWipe");
        refused("pm clear com.tripartitus.zerowipe", "pm clear");
        refused("curl http://example.com", "not on the allowed list");
        refused("/system/bin/pm list packages", "not on the allowed list");
    }

    @Test
    public void protectedAppsStay() {
        refused("pm disable-user com.android.settings", "protected app: com.android.settings");
        refused("pm disable-user --user 0 com.google.android.gms",
                "protected app: com.google.android.gms");
        refused("am force-stop com.android.systemui",
                "protected app: com.android.systemui");
        refused("pm uninstall com.android.phone", "protected app: com.android.phone");
        refused("pm suspend com.android.vending", "protected app: com.android.vending");
        refused("pm enable com.android.settings", "protected app: com.android.settings");
    }

    @Test
    public void argvIsOnlySh() {
        assertTrue(CommandPolicy.checkArgv(new String[]{"sh"}, null, null).allowed);
        assertTrue(CommandPolicy.checkArgv(new String[]{"sh", "-c", "id"}, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(new String[]{"su"}, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(new String[]{"pm", "clear", "x"}, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(new String[]{"sh", "-x"}, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(
                new String[]{"sh", "-c", "reboot"}, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(null, null, null).allowed);
        assertFalse(CommandPolicy.checkArgv(new String[]{"sh"},
                new String[]{"LD_PRELOAD=/tmp/x.so"}, null).allowed);
    }

    @Test
    public void everyRuleHasAReason() {
        assertTrue(CommandPolicy.rulesForDisplay().size() >= 10);
        for (String reason : CommandPolicy.rulesForDisplay().keySet()) {
            assertFalse(reason.isEmpty());
        }
        assertNull(ProtectedApps.firstProtected(java.util.Arrays.asList("pm", "list")));
    }

    @Test
    public void noDestructiveCommandRuns() {
        FakeExecutor executor = new FakeExecutor();
        String[] lines = {
                "pm clear com.example.app",
                "reboot",
                "rm -rf /data",
                "dd if=/dev/zero of=/dev/block/sda",
                "settings put secure lockscreen.disabled 1",
                "pkill zerowipe_shell",
        };
        for (String line : lines) {
            executor.run(line);
        }
        assertEquals(0, executor.started);
    }

    /** A fake executor that counts what the policy would let through. */
    private static final class FakeExecutor {
        int started;

        void run(String line) {
            StdinPolicy.Result result = null;
            try {
                result = StdinPolicy.pump(new java.io.BufferedReader(
                                new java.io.StringReader(line)),
                        new StdinPolicy.Sink() {
                            @Override
                            public void write(String value) {
                                started++;
                            }

                            @Override
                            public void refuse(String value, String reason) {
                                // Nothing runs.
                            }
                        });
            } catch (Exception e) {
                throw new AssertionError(e);
            }
            assertTrue("destructive line must be refused: " + line, result.refused);
        }
    }
}

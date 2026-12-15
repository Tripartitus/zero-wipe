package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class PromptTextTest {

    @Test
    public void titleNamesTheApp() {
        assertEquals("Hail wants shell access", PromptText.title("Hail"));
    }

    @Test
    public void bodyHasTheRequiredWords() {
        String body = PromptText.body("Hail", "com.aistra.hail", 10123);
        assertTrue(body.contains("Hail wants to run commands as the Android shell user"));
        assertTrue(body.contains("Package: com.aistra.hail"));
        assertTrue(body.contains("UID: 10123"));
        assertTrue(body.contains("trust"));
    }

    @Test
    public void unknownNameFallsBack() {
        assertEquals("This app wants shell access", PromptText.title(null));
        assertEquals("This app wants shell access", PromptText.title("   "));
        assertTrue(PromptText.body("", "com.example.app", 10000)
                .contains("This app wants to run commands as the Android shell user"));
    }

    @Test
    public void buttonsAreClear() {
        assertEquals("Allow", PromptText.allow());
        assertEquals("Deny", PromptText.deny());
        assertEquals("Deny and stop asking", PromptText.denyForever());
        assertEquals("Hail can use shell access.", PromptText.saved("Hail", true));
        assertEquals("Hail is denied.", PromptText.saved("Hail", false));
    }
}

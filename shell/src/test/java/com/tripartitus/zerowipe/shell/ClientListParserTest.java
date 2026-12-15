package com.tripartitus.zerowipe.shell;

import org.junit.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ClientListParserTest {

    @Test
    public void readsOnePackagePerLine() {
        String text = "# approved\n"
                + "com.example.one\n"
                + "\n"
                + "  com.example.two  # comment\n"
                + "not a package\n"
                + "com.tripartitus.zerowipe\n"
                + "com.example.one\n";
        List<String> out = ClientListParser.parse(text, "com.tripartitus.zerowipe", 100);
        assertEquals(Arrays.asList("com.example.one", "com.example.two"), out);
    }

    @Test
    public void enforcesMaximum() {
        String text = "com.a.a\ncom.b.b\ncom.c.c\n";
        List<String> out = ClientListParser.parse(text, "com.tripartitus.zerowipe", 2);
        assertEquals(2, out.size());
    }

    @Test
    public void emptyInputIsEmpty() {
        assertTrue(ClientListParser.parse(null, "com.tripartitus.zerowipe", 0).isEmpty());
        assertTrue(ClientListParser.parse("", "com.tripartitus.zerowipe", 0).isEmpty());
    }
}

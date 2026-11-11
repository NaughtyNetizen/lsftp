package com.lsftp.common.util;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class FileNamesTest {

    @Test
    void acceptsOrdinaryAndChineseNames() {
        assertTrue(FileNames.isValid("report.pdf"));
        assertTrue(FileNames.isValid("实验报告 最终版.docx"));
        assertTrue(FileNames.isValid("my-file_v2 (1).tar.gz"));
        assertTrue(FileNames.isValid("a"));
    }

    @Test
    void rejectsNullBlankAndOverlongNames() {
        assertFalse(FileNames.isValid(null));
        assertFalse(FileNames.isValid(""));
        assertFalse(FileNames.isValid("   "));
        assertFalse(FileNames.isValid("a".repeat(256)));
        assertTrue(FileNames.isValid("a".repeat(255)));
    }

    @Test
    void rejectsPathTraversalAndSeparators() {
        assertFalse(FileNames.isValid("../etc/passwd"));
        assertFalse(FileNames.isValid(".."));
        assertFalse(FileNames.isValid("."));
        assertFalse(FileNames.isValid("a..b"));
        assertFalse(FileNames.isValid("dir/file.txt"));
        assertFalse(FileNames.isValid("dir" + (char) 92 + "file.txt"));
        assertFalse(FileNames.isValid("/absolute.txt"));
        assertFalse(FileNames.isValid("C:" + (char) 92 + "windows" + (char) 92 + "x.txt"));
    }

    @Test
    void rejectsWindowsIllegalAndControlCharacters() {
        assertFalse(FileNames.isValid("a:b.txt"));
        assertFalse(FileNames.isValid("a*b.txt"));
        assertFalse(FileNames.isValid("a?b.txt"));
        assertFalse(FileNames.isValid("a\"b.txt"));
        assertFalse(FileNames.isValid("a<b.txt"));
        assertFalse(FileNames.isValid("a>b.txt"));
        assertFalse(FileNames.isValid("a|b.txt"));
        assertFalse(FileNames.isValid("a" + (char) 0 + "b.txt"));
        assertFalse(FileNames.isValid("a" + (char) 10 + "b.txt"));
        assertFalse(FileNames.isValid("a" + (char) 9 + "b.txt"));
    }

    @Test
    void rejectsWindowsReservedDeviceNames() {
        assertFalse(FileNames.isValid("CON"));
        assertFalse(FileNames.isValid("con.txt"));
        assertFalse(FileNames.isValid("NUL.tar.gz"));
        assertFalse(FileNames.isValid("COM1"));
        assertFalse(FileNames.isValid("lpt9.log"));
        assertTrue(FileNames.isValid("CONSOLE.txt"));
        assertTrue(FileNames.isValid("COM10.txt"));
    }
}
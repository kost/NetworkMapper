package org.kost.nmap.android.networkmapper;

import org.junit.Test;

import java.io.File;
import java.util.List;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class ScanProfileTest {

    @Test
    public void nmapProfiles_provideNonRootSafeFallbacksAndRootBadges() {
        List<ScanProfile> profiles = ScanProfile.forTool(ScanTool.NMAP);
        assertFalse(profiles.isEmpty());

        boolean sawIntense = false;
        boolean sawRootOnly = false;
        for (ScanProfile p : profiles) {
            if ("Intense".equals(p.getName())) {
                sawIntense = true;
                assertTrue(p.getArgs(false).contains("-sT"));
                assertFalse(p.getArgs(false).contains("-O"));
                assertTrue(p.getArgs(true).contains("-A"));
            }
            if (p.isRootOnly()) {
                sawRootOnly = true;
                assertTrue(p.getDisplayLabel(false).endsWith("(Root)"));
                assertFalse(p.getDisplayLabel(true).endsWith("(Root)"));
            }
        }
        assertTrue(sawIntense);
        assertTrue(sawRootOnly);
    }

    @Test
    public void ncatSslVerifyProfile_resolvesBundledCaBundleToken() {
        File dataDir = new File("/data/user/0/org.kost.nmap.android.networkmapper/files/nmap");
        boolean foundCaProfile = false;
        for (ScanProfile p : ScanProfile.forTool(ScanTool.NCAT)) {
            if (p.getArgs(false).contains(ScanProfile.CA_BUNDLE_TOKEN)) {
                foundCaProfile = true;
                String resolved = p.getResolvedArgs(false, dataDir);
                assertFalse(resolved.contains(ScanProfile.CA_BUNDLE_TOKEN));
                assertTrue(resolved.contains("ca-bundle.crt"));
            }
        }
        assertTrue(foundCaProfile);
    }

    @Test
    public void customProfileAndInteractiveNcatPreset_haveExpectedProperties() {
        ScanProfile custom = ScanProfile.custom("id-1", "My HTTP", "-sV -p 80,443", false);
        assertTrue(custom.isCustom());
        assertTrue(custom.getDisplayLabel(false).startsWith("★ "));
        assertFalse(custom.getDisplayLabel(false).endsWith("(Root)"));

        ScanProfile customRoot = ScanProfile.custom("id-2", "My SYN", "-sS -p 1-1000", true);
        assertTrue(customRoot.isRootOnly());
        assertTrue(customRoot.getDisplayLabel(false).endsWith("(Root)"));
        assertFalse(customRoot.getDisplayLabel(true).endsWith("(Root)"));

        boolean sawInteractiveConnect = false;
        for (ScanProfile p : ScanProfile.forTool(ScanTool.NCAT)) {
            if ("Interactive Connect".equals(p.getName())) {
                sawInteractiveConnect = true;
                assertFalse(p.getArgs(false).contains("--recv-only"));
            }
        }
        assertTrue(sawInteractiveConnect);
    }
}

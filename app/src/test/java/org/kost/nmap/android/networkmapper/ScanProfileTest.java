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
}

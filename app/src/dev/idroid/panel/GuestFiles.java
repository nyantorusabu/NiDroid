// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.util.Log;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * This project's own files for iOS's side that the package carries as assets and puts into
 * the root at every boot, so that they are always of the package's build: the speaker's
 * driver (guest/audio, scripts/build-audio.sh), which scripts/install-audio.sh puts there
 * from a computer, the installer and DNS daemons, and the optional camera provider.
 * The app also installs the managed preference for an 8-bit framebuffer.
 */
final class GuestFiles {
    private static final String TAG = "iDroid";

    /**
     * The panel's setting for the Apple Account experiment (Settings): `fwprep job` keeps the
     * daemons behind a sign-in running instead of disabling them. Off: they stay as they are.
     */
    static final String APPLE_ACCOUNT = "apple-account";

    private GuestFiles() { }

    static void install(Context c, File root, boolean enableCamera) {
        Device device = Device.current(c);
        if (device == Device.MAC) {
            copy(c, "assets/audio-mac/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
            copy(c, "assets/daemons-mac/", new File(root, "usr/libexec"));
            daemonJobsAndRegistry(c, root);
            timeZone(root, device);
            return;
        }
        if (!device.ios()) {  // the daemons and the driver are built for iOS
            // fwprep's part of an update all the same: its daemon lists and the cache's code
            // patches for a root an older build prepared (iDroid's own jobs it leaves out there).
            daemonJobsAndRegistry(c, root);
            return;
        }
        copy(c, "assets/audio/iDroidAudio.driver/", new File(root, "Library/Audio/Plug-Ins/HAL/iDroidAudio.driver"));
        copy(c, "assets/daemons/", new File(root, "usr/libexec"));
        daemonJobsAndRegistry(c, root);
        shallowFramebuffer(root);
        timeZone(root, device);
        if (enableCamera) camera(c, root);
    }

    private static void camera(Context c, File root) {
        File staging = new File(c.getFilesDir(), "camera-provider");
        if (copy(c, "assets/camera/", staging) == 0) return;
        try {
            // With a "Back Ultra Wide Camera": the back camera at its widest zoom (0.6x on a Galaxy S24 Ultra).
            org.json.JSONObject lenses = CameraLink.capabilities(c);
            File inventory = new File(c.getFilesDir(), "camera-capabilities.json");
            android.util.AtomicFile file = new android.util.AtomicFile(inventory);
            FileOutputStream out = file.startWrite();
            try {
                out.write(lenses.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                file.finishWrite(out);
            } catch (IOException e) {
                file.failWrite(out);
                throw e;
            }
            if (lenses.length() == 0) return;
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            Process p = new ProcessBuilder(fwprep.getPath(), "camera", root.getPath(),
                    new File(staging, "ISP.mediacapture").getPath(), inventory.getPath())
                    .redirectErrorStream(true)
                    .redirectOutput(new File(c.getFilesDir(), "fwprep-camera.log")).start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) {
                p.destroyForcibly();
                Log.w(TAG, "Camera preparation timed out");
            } else if (p.exitValue() != 0) Log.w(TAG, "Camera preparation failed (files/fwprep-camera.log)");
        } catch (IOException | android.hardware.camera2.CameraAccessException | org.json.JSONException | SecurityException e) {
            Log.w(TAG, "Cannot prepare camera", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Follow Android's time zone. /var/db/timezone/localtime names the zone, as the firmware's
     * own Settings writes it (a link into /var/db/timezone/zoneinfo, which tzinit points at the
     * system's zone data). `fwprep data` makes a Data volume with UTC there; without this the
     * status bar's clock is the phone's less its offset from UTC. Set at every boot, so that a
     * zone Android changed to while the guest was off holds at the next. A zone the firmware's data
     * does not have leaves the link as it is.
     */
    private static void timeZone(File root, Device device) {
        timeZoneDataset(root);
        String zone = java.util.TimeZone.getDefault().getID();
        if (!zone.matches("[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+)*")) return;
        if (!new File(root, "usr/share/zoneinfo.default/" + zone).isFile()) {
            Log.w(TAG, "Guest zone data has no " + zone + ": its time zone stays as it is");
            return;
        }
        String target = "/var/db/timezone/zoneinfo/" + zone;
        setTimeZoneLink(new File(root, "private/var/db/timezone/localtime"), target);
        // macOS seeds /etc/localtime as a separate link directly to US/Pacific.
        // The menu bar and date read that link even when the one above is current.
        if (device == Device.MAC) setTimeZoneLink(new File(root, "private/etc/localtime"), target);
    }

    private static void setTimeZoneLink(File link, String target) {
        try {
            if (target.equals(android.system.Os.readlink(link.getPath()))) return;
        } catch (android.system.ErrnoException e) {
            // No link yet, or not a link: made below.
        }
        try {
            File fresh = new File(link.getPath() + ".new");
            fresh.delete();
            link.getParentFile().mkdirs();
            android.system.Os.symlink(target, fresh.getPath());
            android.system.Os.rename(fresh.getPath(), link.getPath());
        } catch (android.system.ErrnoException e) {
            Log.w(TAG, "cannot set guest time zone at " + link, e);
        }
    }

    /**
     * Seed the installed time-zone dataset tzinit reads first: /var/db/timezone/tz/<version>/
     * with the zone data and the ICU data, and /var/db/timezone/tz_latest naming it. Without
     * an installed dataset tzinit falls back to building the system dataset, which fails on
     * this firmware and stops the boot. The dataset points at the system's own zone and ICU
     * data, which is what the firmware installs as the current dataset.
     *
     * What tzinit looks for in a dataset: the zone data as <dataset>/zoneinfo, and the ICU
     * schema as a file named icutz<schema>.dat inside a directory <dataset>/icutz, where
     * <schema> is /usr/share/icu/icutzformat.txt. A directory iterator over a missing
     * icutz/ throws, which stops the boot, so the directory and the file must both be
     * there; a link named icutz<schema> to the ICU directory is not what it scans.
     * Idempotent: every piece is checked before it is made, and a tz_latest already
     * naming a dataset keeps naming it.
     */
    private static void timeZoneDataset(File root) {
        File tzDir = new File(root, "private/var/db/timezone");
        File tzLatest = new File(tzDir, "tz_latest");
        String version = null;
        try {
            String target = android.system.Os.readlink(tzLatest.getPath());
            if (target != null && target.startsWith("/var/db/timezone/tz/")) {
                version = target.substring("/var/db/timezone/tz/".length());
            }
        } catch (android.system.ErrnoException e) {
            // No current dataset: seed one below.
        }
        if (version == null || version.isEmpty() || version.contains("/")) {
            version = readSmallText(new File(root, "usr/share/zoneinfo.default/+VERSION"));
        }
        String schema = readSmallText(new File(root, "usr/share/icu/icutzformat.txt"));
        if (version == null || schema == null
                || !version.matches("[0-9]+[a-z]+(\\.[0-9]+)?(\\.[0-9]+)?")
                || !schema.matches("[0-9]+[lbe]")) {
            Log.w(TAG, "Guest time zone data has no usable version or ICU schema; dataset not seeded");
            return;
        }
        File dataset = new File(tzDir, "tz/" + version);
        dataset.mkdirs();
        setTimeZoneLink(new File(dataset, "zoneinfo"), "/usr/share/zoneinfo.default");
        File icutz = new File(dataset, "icutz");
        icutz.mkdirs();
        // The earlier seeding put a link named icutz<schema> to the ICU directory here;
        // that is not a file tzinit scans, so it goes.
        removeTimeZoneLink(new File(dataset, "icutz" + schema));
        String icuData = icuDataFile(root);
        if (icuData == null) {
            Log.w(TAG, "Guest ICU data file not found; time-zone dataset incomplete");
        } else {
            setTimeZoneLink(new File(icutz, "icutz" + schema + ".dat"), icuData);
        }
        setTimeZoneLink(tzLatest, "/var/db/timezone/tz/" + version);
    }

    /** Removes a link, if one is there; a real file or directory is left alone. */
    private static void removeTimeZoneLink(File link) {
        try {
            android.system.Os.readlink(link.getPath());
        } catch (android.system.ErrnoException e) {
            return; // no link there
        }
        if (!link.delete()) Log.w(TAG, "cannot remove guest time zone link " + link);
    }

    /** The system's ICU data file, e.g. /usr/share/icu/icudt78l.dat, or null. */
    private static String icuDataFile(File root) {
        String[] names = new File(root, "usr/share/icu").list();
        if (names == null) return null;
        for (String name : names) {
            if (name.matches("icudt[0-9]+[lbe]\\.dat")) return "/usr/share/icu/" + name;
        }
        return null;
    }

    private static String readSmallText(File file) {
        try (FileInputStream in = new FileInputStream(file)) {
            byte[] bytes = new byte[64];
            int n = in.read(bytes);
            if (n <= 0) return null;
            return new String(bytes, 0, n, java.nio.charset.StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * The IOKit registry of this build's fwprep: `fwprep registry -root` makes it again when an
     * older one made it, from the device tree the root keeps, or, in a root installed before
     * it kept one, from the download's or by updating the existing registry in place.
     */
    private static void registry(Context c, File root) {
        File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
        if (!fwprep.exists()) return;
        File tree = new File(FirmwareDownload.dir(c), Device.current(c).deviceTree());
        java.util.List<String> cmd = new java.util.ArrayList<>(
                Arrays.asList(fwprep.getPath(), "registry", "-root", root.getPath()));
        if (tree.exists()) cmd.add(tree.getPath());
        try {
            Process p = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-registry.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep registry failed (files/fwprep-registry.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot make the registry again", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Core Animation composites into an 8-bit framebuffer: a managed preference of the user,
     * CAEnableDeepFramebuffer false, which `fwprep data` writes into a Data volume it makes, and
     * this into one made before. Without it the firmware's display (extended colour) gets a
     * deep framebuffer, RGB10A8_2P_XR10 with its alpha in a plane of its own, whose pipelines
     * read that plane in place, which a GPU without VK_EXT_attachment_feedback_loop_layout
     * cannot (backboardd aborts), and whose 10-bit words the display shows as 8-bit ones.
     * A file there with the key is left as it is.
     */
    private static void shallowFramebuffer(File root) {
        File f = new File(root, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist");
        String key = "CAEnableDeepFramebuffer";
        try {
            if (f.exists() && new String(readAll(f), java.nio.charset.StandardCharsets.ISO_8859_1).contains(key)) return;
            if (!f.getParentFile().isDirectory() && !f.getParentFile().mkdirs()) throw new IOException("no " + f.getParent());
            String plist = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                    + "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                    + "<plist version=\"1.0\">\n<dict>\n\t<key>" + key + "</key>\n\t<false/>\n</dict>\n</plist>\n";
            File fresh = new File(f.getPath() + ".new");
            try (OutputStream out = new FileOutputStream(fresh)) {
                out.write(plist.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            fresh.setReadable(true, false);
            if (!fresh.renameTo(f)) throw new IOException("cannot put " + f + " in place");
        } catch (IOException e) {
            Log.w(TAG, "cannot set the framebuffer's depth", e);
        }
    }

    /**
     * The two fwprep checks that run before every boot, together: the job cache
     * (launchd.plist) and the IOKit registry (registry.bin and its stamp) are
     * independent subcommands writing different files, so they run at once instead
     * of one after the other. Neither depends on the framebuffer or the time zone,
     * which still run after them.
     */
    private static void daemonJobsAndRegistry(Context c, File root) {
        Thread jobs = new Thread(() -> daemonJobs(c, root));
        Thread reg = new Thread(() -> registry(c, root));
        jobs.start();
        reg.start();
        try {
            jobs.join();
            reg.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            // The checks still have to finish before the boot starts: wait them out.
            try {
                jobs.join();
                reg.join();
            } catch (InterruptedException ignored) {
            }
        }
    }

    /**
     * fwprep owns the job cache, which a firmware install replaces: `fwprep job` decides what
     * a root needs (an older prune version, a missing stamp, iDroid's jobs, the guest daemons
     * present) and changes nothing where it is current, so it runs before every boot.
     */
    private static void daemonJobs(Context c, File root) {
        if (!new File(root, "System/Library/xpc/launchd.plist").exists()
                && !new File(root, "System/Library/xpc/launchd.plist.orig").exists()) return;
        try {
            File fwprep = new File(c.getApplicationInfo().nativeLibraryDir, "libfwprep.so");
            if (!fwprep.exists()) {
                Log.w(TAG, "no fwprep in this build: cannot register guest daemons");
                return;
            }
            java.util.List<String> cmd = new java.util.ArrayList<>(
                    Arrays.asList(fwprep.getPath(), "job", "-root", root.getPath()));
            if (c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(APPLE_ACCOUNT, false))
                cmd.add("-apple-experimental");
            Process p = new ProcessBuilder(cmd)
                    .redirectErrorStream(true)
                    .redirectOutput(new File(root.getParentFile(), "fwprep-job.log"))
                    .start();
            if (!p.waitFor(30, java.util.concurrent.TimeUnit.SECONDS)) p.destroy();
            else if (p.exitValue() != 0) Log.w(TAG, "fwprep job failed (files/fwprep-job.log)");
        } catch (IOException e) {
            Log.w(TAG, "cannot register guest daemons", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /** Applies exact POSIX permissions (e.g. 0755 or 0644), propagating errors as IOException. */
    static void chmod(File f, int mode) throws IOException {
        try {
            android.system.Os.chmod(f.getPath(), mode);
        } catch (android.system.ErrnoException e) {
            throw new IOException("chmod " + Integer.toOctalString(mode) + " " + f, e);
        }
    }

    /**
     * The package's files under `prefix` into `to`, where they differ; none: nothing.
     * Returns how many files the package has there (0 also when it cannot be read).
     */
    static int copy(Context c, String prefix, File to) {
        try {
            return BundleAssets.install(
                    new File(c.getApplicationInfo().sourceDir), prefix, to, true, GuestFiles::chmod);
        } catch (IOException e) {
            Log.w(TAG, "cannot install " + prefix, e);
            return 0;
        }
    }

    // An APK built without the iOS SDK has no bundled files to update.
    static boolean differs(Context c, String prefix, File installed) throws IOException {
        try (ZipFile apk = new ZipFile(c.getApplicationInfo().sourceDir)) {
            for (Enumeration<? extends ZipEntry> all = apk.entries(); all.hasMoreElements(); ) {
                ZipEntry e = all.nextElement();
                if (e.isDirectory() || !e.getName().startsWith(prefix)) continue;
                File file = new File(installed, e.getName().substring(prefix.length()));
                if (!file.isFile() || file.length() != e.getSize()) return true;
                try (InputStream in = apk.getInputStream(e)) {
                    if (!Arrays.equals(readAll(in), readAll(file))) return true;
                }
            }
        }
        return false;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        for (int n; (n = in.read(buf)) > 0; ) all.write(buf, 0, n);
        return all.toByteArray();
    }

    private static byte[] readAll(File f) throws IOException {
        try (InputStream in = new FileInputStream(f)) {
            return readAll(in);
        }
    }
}

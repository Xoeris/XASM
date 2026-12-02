package xasm.kernel.catalyst;

import android.util.Log;
import java.io.BufferedReader;
import java.io.DataOutputStream;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import android.content.Context;
import android.content.SharedPreferences;

@SuppressWarnings("all")
public class SuAHxCSPCatalyst {

    private static final String TAG = "SHADOWREAPER";
    private static ScheduledExecutorService executor;
    private static final String PREFS_NAME = "hyperion_exclusions";
    private static final String KEY_EXCLUSIONS = "excluded_ips";

    private static final String[] BLACKLIST_PROCESSES = {
        "com.chelpus.lackypatch", "catch_.me_.if_.you_.can", "com.gameguardian", 
        "com.topjohnwu.magisk", "com.koushikdutta.superuser", "com.thirdparty.superuser",
        "eu.chainfire.supersu", "com.noshufou.android.su", "com.formyhm.h6ks.h6ks",
        "org.meowcat.edxposed.manager", "org.lsposed.manager", "com.solohsu.magisk.edxp",
        "com.saurik.substrate", "com.bitcup.fluxion", "com.offsec.nethunter"
    };

    private static final String[] BLACKLIST_IPS = {
        "185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153" // Example Phishing/Malware IPs
    };

    private static final String[] SYSTEM_HOST_EXCLUSIONS = {
        "127.0.0.1", "0.0.0.0", "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "208.67.222.222"
    };

    public static List<String> getDynamicExclusions(Context context) {
        if (context == null) return new ArrayList<>();
        SharedPreferences prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        String saved = prefs.getString(KEY_EXCLUSIONS, "");
        List<String> list = new ArrayList<>();
        if (!saved.isEmpty()) {
            for (String s : saved.split(",")) {
                String trimmed = s.trim();
                if (!trimmed.isEmpty()) list.add(trimmed);
            }
        }
        return list;
    }

    public static void addExclusion(Context context, String ip) {
        if (ip == null || ip.trim().isEmpty()) return;
        List<String> list = getDynamicExclusions(context);
        String trimmedIp = ip.trim();
        if (!list.contains(trimmedIp)) {
            list.add(trimmedIp);
            saveExclusions(context, list);
        }
    }

    public static void removeExclusion(Context context, String ip) {
        List<String> list = getDynamicExclusions(context);
        if (list.remove(ip)) {
            saveExclusions(context, list);
        }
    }

    private static void saveExclusions(Context context, List<String> list) {
        if (context == null) return;
        SharedPreferences prefs = context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            sb.append(list.get(i).trim());
            if (i < list.size() - 1) sb.append(",");
        }
        
        Log.d(TAG, "Saving exclusions: " + sb.toString());
        prefs.edit().putString(KEY_EXCLUSIONS, sb.toString()).commit();
    }

    /**
     * Gathers PIDs that should never be targeted by security operations.
     * Includes current process, child processes, and any process with "xasm" in its cmdline.
     */
    private static Set<Integer> getProtectedPids() {
        Set<Integer> pids = new HashSet<>();
        pids.add(android.os.Process.myPid());
        pids.add(1); // init
        pids.add(0); // kernel
        
        // Android Zygote and System Server are critical
        try {
            Process p = Runtime.getRuntime().exec("pgrep -f zygote|system_server|surfaceflinger|composer");
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line;
            while ((line = r.readLine()) != null) {
                try { pids.add(Integer.parseInt(line.trim())); } catch (Exception ignored) {}
            }
        } catch (Exception ignored) {}

        try {
            File proc = new File("/proc");
            File[] files = proc.listFiles();
            if (files != null) {
                for (File file : files) {
                    if (file.isDirectory() && file.getName().matches("\\d+")) {
                        try {
                            int pid = Integer.parseInt(file.getName());
                            if (pid < 100) { // Protect low-level kernel threads
                                pids.add(pid);
                                continue;
                            }
                            File cmdline = new File(file, "cmdline");
                            if (cmdline.exists()) {
                                BufferedReader r = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(cmdline)));
                                String line = r.readLine();
                                if (line != null) {
                                    String low = line.toLowerCase();
                                    if (low.contains("xasm") || low.contains("android.systemui") || low.contains("com.android.") || low.contains("google.android.")) {
                                        pids.add(pid);
                                    }
                                }
                                r.close();
                            }
                        } catch (Exception ignored) {}
                    }
                }
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to resolve protected PIDs: " + e.getMessage());
        }
        return pids;
    }

    private static boolean isProtected(int pid) {
        return getProtectedPids().contains(pid);
    }

    private static boolean isProtected(String pidStr) {
        try {
            return isProtected(Integer.parseInt(pidStr));
        } catch (Exception e) { return false; }
    }

    public interface IntrusionListener {
        void onIntrusionDetected(String name, String ip, String location, String pid);
    }

    public static String getProcessName(String pid) {
        try {
            Process p = Runtime.getRuntime().exec("ps -p " + pid + " -o comm=");
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String name = r.readLine();
            if (name != null && !name.isEmpty()) return name.trim();
        } catch (Exception ignored) {}
        
        try {
            File cmdline = new File("/proc/" + pid + "/cmdline");
            if (cmdline.exists()) {
                BufferedReader r = new BufferedReader(new InputStreamReader(new java.io.FileInputStream(cmdline)));
                String line = r.readLine();
                if (line != null) {
                    int firstNull = line.indexOf(0);
                    if (firstNull != -1) line = line.substring(0, firstNull);
                    String[] parts = line.split("/");
                    return parts[parts.length - 1].trim();
                }
            }
        } catch (Exception ignored) {}
        
        return "Unknown Process";
    }

    public static String getIpLocation(String ip) {
        if (ip == null || ip.isEmpty() || ip.equals("127.0.0.1") || ip.equals("0.0.0.0")) return "Local Network|0|0|Local";
        
        java.net.HttpURLConnection conn = null;
        try {
            // Using a fixed order for line format
            java.net.URL url = new java.net.URL("http://ip-api.com/line/" + ip + "?fields=status,country,city,lat,lon,isp");
            conn = (java.net.HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "Mozilla/5.0");

            BufferedReader r = new BufferedReader(new InputStreamReader(conn.getInputStream()));
            String status = r.readLine();
            if ("success".equals(status)) {
                String country = r.readLine(); // Line 2
                String city = r.readLine();    // Line 3
                String lat = r.readLine();     // Line 4
                String lon = r.readLine();     // Line 5
                String isp = r.readLine();     // Line 6
                
                Log.d("SU_CATALYST", "Trace Result: " + city + " | " + lat + "," + lon);
                // Return format: City, Country|lat|lon|ISP
                return city + ", " + country + "|" + lat + "|" + lon + "|" + isp;
            }
        } catch (Exception e) {
            Log.e(TAG, "IP Geolocation Error: " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
        return "Location Unknown|0|0|Unknown";
    }

    public static void startSentinel(final Context context, final IntrusionListener listener) {
        if (executor != null && !executor.isShutdown()) return;

        Log.e(TAG, "[KERNEL_ENGINE] SENTINEL ONLINE. Scanning connections and processes...");

        executor = Executors.newSingleThreadScheduledExecutor();
        executor.scheduleAtFixedRate(new Runnable() {
            @Override
            public void run() {
                try {
                    // 1. Scan Network Connections
                    String intrusionData = scanRootConnections(context);
                    if (!intrusionData.equals("CLEAN") && !intrusionData.equals("SCAN_FAILED")) {
                        String[] data = intrusionData.split("\\|");
                        String ip = data[0];
                        String pid = data[1];
                        
                        String name = getProcessName(pid);
                        String location = getIpLocation(ip);
                        
                        if (listener != null) {
                            listener.onIntrusionDetected(name, ip, location, pid);
                        }
                    }

                    // 2. Scan for Blacklisted Processes (Anti-Cheat/Hacker)
                    scanAndKillBlacklistedProcesses();

                    // 3. Apply Firewall for Blacklisted IPs (Anti-Fraud/Phishing)
                    applyIptablesBlacklist();

                } catch (Exception e) {
                    Log.e(TAG, "Engine Scan Error: " + e.toString());
                }
            }
        }, 0, 2, TimeUnit.SECONDS);
    }

    private static void scanAndKillBlacklistedProcesses() {
        Set<Integer> protectedPids = getProtectedPids();
        for (String pkg : BLACKLIST_PROCESSES) {
            try {
                // Do not target ourselves even if package name matches
                if (pkg.contains("xasm")) continue;

                Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", "pgrep -f " + pkg});
                BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
                String pidStr;
                while ((pidStr = r.readLine()) != null) {
                    if (pidStr.isEmpty()) continue;
                    
                    // Safety check: Don't kill system UIDs
                    int uid = getUidForPid(pidStr);
                    if (uid != -1 && uid < 10000) continue;

                    int pid = Integer.parseInt(pidStr);
                    if (protectedPids.contains(pid)) continue;

                    Log.e(TAG, "[!] THREAT DETECTED: Force-stopping package " + pkg + " (PID: " + pid + ")");
                    // am force-stop is safer as it won't stop system-critical packages even if asked
                    Runtime.getRuntime().exec(new String[]{"su", "-c", "am force-stop " + pkg});
                }
            } catch (Exception ignored) {}
        }
    }

    private static void applyIptablesBlacklist() {
        for (String ip : BLACKLIST_IPS) {
            try {
                Runtime.getRuntime().exec("su -c iptables -C INPUT -s " + ip + " -j DROP");
            } catch (Exception e) {
                // If check fails, it means rule doesn't exist, so add it
                try {
                    Log.e(TAG, "[!] SECURITY SHIELD: Blocking malicious IP: " + ip);
                    Runtime.getRuntime().exec("su -c iptables -I INPUT -s " + ip + " -j DROP");
                    Runtime.getRuntime().exec("su -c iptables -I OUTPUT -d " + ip + " -j DROP");
                } catch (Exception ignored) {}
            }
        }
    }

    public static void stopSentinel() {
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }

    private static String scanRootConnections(Context context) {
        Set<Integer> protectedPids = getProtectedPids();
        List<String> dynamicExclusions = getDynamicExclusions(context);
        
        try {
            Process process = Runtime.getRuntime().exec("su");
            DataOutputStream os = new DataOutputStream(process.getOutputStream());
            os.writeBytes("netstat -tunp | grep ESTABLISHED\n");
            os.writeBytes("exit\n");
            os.flush();

            BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.contains("ESTABLISHED")) {
                    String[] columns = line.trim().split("\\s+");
                    if (columns.length >= 7) {
                        String foreignAddr = columns[4];
                        String foreignIp;
                        
                        // Handle IPv6 and Port splitting
                        int lastColon = foreignAddr.lastIndexOf(':');
                        if (lastColon != -1) {
                            foreignIp = foreignAddr.substring(0, lastColon);
                        } else {
                            foreignIp = foreignAddr;
                        }
                        
                        // Strip IPv6 brackets if present
                        if (foreignIp.startsWith("[") && foreignIp.endsWith("]")) {
                            foreignIp = foreignIp.substring(1, foreignIp.length() - 1);
                        }
                        
                        // Resolve IPv4 mapped IPv6 addresses
                        if (foreignIp.startsWith("::ffff:")) {
                            foreignIp = foreignIp.substring(7);
                        }
                        
                        boolean isExcluded = false;
                        for (String host : SYSTEM_HOST_EXCLUSIONS) {
                            if (foreignIp.contains(host)) {
                                isExcluded = true;
                                break;
                            }
                        }
                        if (!isExcluded) {
                            for (String host : dynamicExclusions) {
                                if (foreignIp.contains(host)) {
                                    isExcluded = true;
                                    break;
                                }
                            }
                        }

                        if (isExcluded) continue;
                        
                        String pidStr = columns[6].split("/")[0];
                        try {
                            int pid = Integer.parseInt(pidStr);
                            if (protectedPids.contains(pid)) continue; // Ignore protected processes
                        } catch (Exception ignored) {}
                        
                        return foreignIp + "|" + pidStr;
                    }
                }
            }
        } catch (Exception e) { return "SCAN_FAILED"; }
        return "CLEAN";
    }

    public static void executeAbsoluteAnnihilation(String targetIp, String targetPid) {
        if (targetPid == null || targetPid.isEmpty() || targetPid.equals("0")) return;

        // 1. Resolve UID and check for System-Critical status
        int uid = getUidForPid(targetPid);
        if (uid != -1 && uid < 10000) {
             Log.w(TAG, "ABORT: Target PID " + targetPid + " belongs to SYSTEM UID " + uid + ". Refusing to kill.");
             return;
        }

        if (isProtected(targetPid)) {
            Log.e(TAG, "Annihilation aborted: Target PID [" + targetPid + "] is PROTECTED.");
            return;
        }

        Log.e(TAG, "[!] EXECUTING SAFE ANNIHILATION: " + targetIp + " (PID: " + targetPid + ")");
        
        new Thread(() -> {
            try {
                // Get process name/package from PID
                String pkgName = getProcessName(targetPid);
                
                Process p = Runtime.getRuntime().exec("su");
                DataOutputStream os = new DataOutputStream(p.getOutputStream());
                
                // Use force-stop if it looks like a package name
                if (pkgName != null && pkgName.contains(".")) {
                    Log.d(TAG, "Targeting package: " + pkgName);
                    os.writeBytes("am force-stop " + pkgName + "\n");
                } else {
                    // Fallback to kill only if we can't resolve package, but we've already checked UID
                    os.writeBytes("kill -9 " + targetPid + "\n");
                }
                
                os.writeBytes("iptables -I INPUT -s " + targetIp + " -j DROP\n");
                os.writeBytes("iptables -I OUTPUT -d " + targetIp + " -j DROP\n");
                os.writeBytes("exit\n");
                os.flush();
                p.waitFor();
                Log.i(TAG, "Safe annihilation sequence completed for " + targetIp);
            } catch (Exception e) {
                Log.e(TAG, "Core Annihilation failed: " + e.getMessage());
            }
        }).start();
    }

    private static int getUidForPid(String pid) {
        try {
            // Using 'stat' on the proc directory is a reliable way to get the UID of a process
            Process p = Runtime.getRuntime().exec(new String[]{"su", "-c", "stat -c %u /proc/" + pid});
            BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()));
            String line = r.readLine();
            if (line != null) return Integer.parseInt(line.trim());
        } catch (Exception ignored) {}
        return -1;
    }

    // --- Encrypted DNS Control (Root Implementation) ---

    public static void setEncryptedDns(Context context, boolean enabled) {
        new Thread(() -> {
            try {
                Process p = Runtime.getRuntime().exec("su");
                DataOutputStream os = new DataOutputStream(p.getOutputStream());
                if (enabled) {
                    os.writeBytes("settings put global private_dns_mode hostname\n");
                    os.writeBytes("settings put global private_dns_specifier 1dot1dot1dot1.cloudflare-dns.com\n");
                    Log.i(TAG, "Root: Encrypted DNS (DoH) enabled via Cloudflare.");
                } else {
                    os.writeBytes("settings put global private_dns_mode off\n");
                    Log.i(TAG, "Root: Encrypted DNS disabled.");
                }
                os.writeBytes("exit\n");
                os.flush();
                p.waitFor();
            } catch (Exception e) {
                Log.e(TAG, "Failed to set Private DNS via Root", e);
            }
        }).start();
    }

    public static void executePurgeAll() {
        Log.e(TAG, "[!] INITIATING GLOBAL PURGE OF UNAUTHORIZED CONNECTIONS");
        new Thread(() -> {
            try {
                Set<Integer> protectedPids = getProtectedPids();
                
                // Get all established connections first
                Process pNet = Runtime.getRuntime().exec("su -c netstat -tunp | grep ESTABLISHED | grep -v '127.0.0.1'");
                BufferedReader reader = new BufferedReader(new InputStreamReader(pNet.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) {
                    String[] cols = line.trim().split("\\s+");
                    if (cols.length >= 7) {
                        String pidInfo = cols[6];
                        if (pidInfo.contains("/")) {
                            String pidStr = pidInfo.split("/")[0];
                            try {
                                int pid = Integer.parseInt(pidStr);
                                if (!protectedPids.contains(pid)) {
                                    // Verify UID safety
                                    int uid = getUidForPid(pidStr);
                                    if (uid != -1 && uid < 10000) continue;

                                    Log.w(TAG, "Purging unauthorized connection PID: " + pid);
                                    
                                    // Try to resolve to package name for safer termination
                                    String pkg = getProcessName(pidStr);
                                    if (pkg != null && pkg.contains(".")) {
                                        Runtime.getRuntime().exec(new String[]{"su", "-c", "am force-stop " + pkg});
                                    } else {
                                        Runtime.getRuntime().exec(new String[]{"su", "-c", "kill -9 " + pid});
                                    }
                                }
                            } catch (Exception ignored) {}
                        }
                    }
                }
                pNet.waitFor();
            } catch (Exception e) {
                Log.e(TAG, "Global Purge failed: " + e.getMessage());
            }
        }).start();
    }
}

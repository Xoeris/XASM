package xasm.kernel.catalyst;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.TrafficStats;
import android.util.Log;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Non-Root Standard Catalyst (NrAHxCSP)
 * Uses standard Android APIs to monitor system state without requiring root or system privileges.
 */
public class NrAHxCSPCatalyst {
    private static final String TAG = "NR_CATALYST";
    private static ScheduledExecutorService executor;
    private static long lastRxBytes = 0;
    private static long lastTxBytes = 0;

    public static void startMonitoring(final Context context) {
        if (executor != null && !executor.isShutdown()) return;

        Log.i(TAG, "Standard Shield Online [User Mode Engine]");
        
        lastRxBytes = TrafficStats.getTotalRxBytes();
        lastTxBytes = TrafficStats.getTotalTxBytes();

        executor = Executors.newSingleThreadScheduledExecutor();
        executor.scheduleAtFixedRate(() -> {
            try {
                auditNetworkUsage(context);
            } catch (Exception e) {
                Log.e(TAG, "Analysis Error: " + e.getMessage());
            }
        }, 0, 10, TimeUnit.SECONDS);
    }

    private static void auditNetworkUsage(Context context) {
        long currentRx = TrafficStats.getTotalRxBytes();
        long currentTx = TrafficStats.getTotalTxBytes();
        
        if (lastRxBytes != 0 && (currentRx - lastRxBytes) > 5 * 1024 * 1024) {
             Log.w(TAG, "High Download Activity detected in background.");
        }
        
        lastRxBytes = currentRx;
        lastTxBytes = currentTx;

        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm != null) {
            Network activeNetwork = cm.getActiveNetwork();
            NetworkCapabilities caps = cm.getNetworkCapabilities(activeNetwork);
            if (caps != null && !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_TRUSTED)) {
                Log.w(TAG, "Connected to UNTRUSTED network! Communication Shield recommended.");
            }
        }
    }
    
    public static void stopMonitoring() {
        if (executor != null) {
            executor.shutdownNow();
            executor = null;
        }
    }
}

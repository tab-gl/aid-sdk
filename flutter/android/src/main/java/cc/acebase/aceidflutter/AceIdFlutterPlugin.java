package cc.acebase.aceidflutter;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.net.Uri;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.browser.customtabs.CustomTabsClient;
import androidx.browser.customtabs.CustomTabsIntent;

import java.util.Collections;

import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.embedding.engine.plugins.activity.ActivityAware;
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding;
import io.flutter.plugin.common.MethodCall;
import io.flutter.plugin.common.MethodChannel;

/**
 * Opens the sign-in page in a Custom Tab.
 *
 * <p>It keeps no state and waits for no result. The callback is a link to the
 * application, which Android delivers even when it ended the process while the
 * browser was open. The result of an Auth Tab would be lost in that case.
 */
public final class AceIdFlutterPlugin
        implements FlutterPlugin, ActivityAware, MethodChannel.MethodCallHandler {

    // The value of EXTRA_ENABLE_EPHEMERAL_BROWSING, which androidx.browser 1.8
    // does not have yet. Browsers without support ignore it.
    private static final String EPHEMERAL =
            "androidx.browser.customtabs.extra.ENABLE_EPHEMERAL_BROWSING";

    @Nullable private MethodChannel channel;
    @Nullable private Activity activity;

    @Override
    public void onAttachedToEngine(@NonNull FlutterPluginBinding binding) {
        channel = new MethodChannel(binding.getBinaryMessenger(), "ace_id_flutter");
        channel.setMethodCallHandler(this);
    }

    @Override
    public void onDetachedFromEngine(@NonNull FlutterPluginBinding binding) {
        if (channel != null) {
            channel.setMethodCallHandler(null);
            channel = null;
        }
    }

    @Override
    public void onMethodCall(@NonNull MethodCall call, @NonNull MethodChannel.Result result) {
        if (!call.method.equals("openCustomTab")) {
            result.notImplemented();
            return;
        }
        final Activity current = activity;
        final String url = call.argument("url");
        if (current == null || url == null) {
            result.error("NO_ACTIVITY", "The application has no visible activity", null);
            return;
        }
        final CustomTabsIntent tab = new CustomTabsIntent.Builder().build();
        // Without a package, an installed application that claims the links of
        // the provider could open instead of the browser.
        tab.intent.setPackage(CustomTabsClient.getPackageName(current, Collections.emptyList()));
        if (Boolean.TRUE.equals(call.<Boolean>argument("preferEphemeral"))) {
            tab.intent.putExtra(EPHEMERAL, true);
        }
        try {
            tab.launchUrl(current, Uri.parse(url));
            result.success(null);
        } catch (ActivityNotFoundException | SecurityException error) {
            result.error("NO_BROWSER", "No browser can open the sign-in page", null);
        }
    }

    @Override
    public void onAttachedToActivity(@NonNull ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onReattachedToActivityForConfigChanges(@NonNull ActivityPluginBinding binding) {
        activity = binding.getActivity();
    }

    @Override
    public void onDetachedFromActivity() {
        activity = null;
    }

    @Override
    public void onDetachedFromActivityForConfigChanges() {
        activity = null;
    }
}

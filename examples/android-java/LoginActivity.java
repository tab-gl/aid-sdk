package com.example.app;

import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;

import java.io.Closeable;
import java.io.IOException;

import tab.aid.sdk.AceID;
import tab.aid.sdk.AidAuthorizationOptions;
import tab.aid.sdk.AidException;
import tab.aid.sdk.AidResultCallback;
import tab.aid.sdk.AidSession;
import tab.aid.sdk.AidSessionState;
import tab.aid.sdk.AuthorizationRequest;

/**
 * Java integration, without any Kotlin or coroutine type.
 *
 * Every suspend function of the SDK has two Java counterparts: an overload that
 * takes a callback, delivered on the main thread, and a {@code ...Future} method
 * that returns a {@code CompletableFuture} (API 24+). An observer replaces
 * {@code StateFlow}.
 *
 * Declare this activity {@code singleTask} with an intent filter for the redirect
 * URI, so the browser returns to {@link #onNewIntent}.
 */
public class LoginActivity extends AppCompatActivity {
    private static final String TAG = "AceID";

    private AceID aceID;
    private TextView status;
    @Nullable private Closeable observation;

    @Override
    protected void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // Views need an attached context, so create them here, not in a field initializer.
        status = new TextView(this);
        Button signIn = new Button(this);
        signIn.setText("Sign in");
        signIn.setOnClickListener(view -> signIn());
        Button signOut = new Button(this);
        signOut.setText("Sign out");
        signOut.setOnClickListener(view -> aceID.logout(this));

        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.addView(status);
        layout.addView(signIn);
        layout.addView(signOut);
        setContentView(layout);

        try {
            // A real application shares one client, for example from its Application class.
            aceID = new AceID.Builder(
                    "https://id.ace-base.cc",
                    "your-public-client-id",
                    "com.example.app:/oauth/callback")
                    .scope("openid profile email")
                    .logger((event, errorType) -> Log.i(TAG, event + " " + errorType))
                    .build();
        } catch (AidException error) {
            throw new IllegalStateException("Ace ID is misconfigured", error);
        }

        // Process death can deliver the callback here instead of onNewIntent.
        if (savedInstanceState == null) completeSignIn(getIntent());
    }

    @Override
    protected void onStart() {
        super.onStart();
        // Delivers the current state now, then the restored session and every later change.
        observation = aceID.observeSession(this, this::render);
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (observation == null) return;
        try {
            observation.close();
        } catch (IOException ignored) {
            // Closeable declares it; an observation never throws it.
        }
        observation = null;
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        completeSignIn(intent);
    }

    private void signIn() {
        AidAuthorizationOptions options;
        try {
            options = new AidAuthorizationOptions.Builder().prompt("select_account").build();
        } catch (AidException error) {
            throw new IllegalStateException("Invalid sign-in options", error);
        }
        aceID.startAuthorization(this, options, new AidResultCallback<AuthorizationRequest>() {
            @Override
            public void onSuccess(@NonNull AuthorizationRequest request) {
                // The browser is open. The result arrives through onNewIntent.
            }

            @Override
            public void onError(@NonNull Throwable error) {
                Log.w(TAG, "Could not start sign-in", error);
                status.setText("Could not start sign-in");
            }
        });
    }

    private void completeSignIn(@Nullable Intent intent) {
        String callbackUrl = intent == null ? null : intent.getDataString();
        if (callbackUrl == null) return;
        aceID.handleCallback(this, callbackUrl, new AidResultCallback<AidSession>() {
            @Override
            public void onSuccess(@NonNull AidSession session) {
                // The observer renders the new state.
            }

            @Override
            public void onError(@NonNull Throwable error) {
                Log.w(TAG, "Sign-in failed", error);
                status.setText("Sign-in failed");
            }
        });
    }

    /** Refreshes an expired session. Call it when the user asks to continue. */
    private void refresh() {
        aceID.refreshSession(this, new AidResultCallback<AidSession>() {
            @Override
            public void onSuccess(@NonNull AidSession session) {
                Log.i(TAG, "Session refreshed");
            }

            @Override
            public void onError(@NonNull Throwable error) {
                Log.w(TAG, "Refresh failed", error);
            }
        });
    }

    private void render(AidSessionState state) {
        status.setOnClickListener(null);
        switch (state.getStatus()) {
            case AUTHENTICATED:
                String email = state.getAccountOrNull().getEmail();
                status.setText("Signed in as " + (email != null ? email : state.getAccountOrNull().getSubject()));
                break;
            case EXPIRED:
                status.setText("Session expired, tap to refresh");
                status.setOnClickListener(view -> refresh());
                break;
            case REFRESH_FAILED:
                status.setText("Could not refresh the session");
                break;
            default:
                status.setText("Signed out");
        }
    }
}

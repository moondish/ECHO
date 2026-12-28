package org.echo.client

import android.app.KeyguardManager
import android.content.Intent
import android.os.Build
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * ECHO v2.1 Android MainActivity (`WP-7C`):
 * - Bridges `org.echo.client/platform` MethodChannel to [EchoForegroundService]
 * - Supports `FLAG_SECURE` screen-capture & recents leakage prevention
 * - Uses FlutterFragmentActivity for native biometric Presence Challenge (`local_auth`)
 */
class MainActivity : FlutterFragmentActivity() {
    companion object {
        private const val CHANNEL = "org.echo.client/platform"
        private const val REQUEST_PRESENCE = 7301
    }

    private var pendingPresenceResult: MethodChannel.Result? = null

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "setForegroundKeepalive" -> {
                        val enabled = call.argument<Boolean>("enabled") ?: false
                        val tier = call.argument<String>("tier") ?: "smart"
                        val intent = Intent(this, EchoForegroundService::class.java).apply {
                            putExtra(EchoForegroundService.EXTRA_TIER, tier)
                        }
                        if (enabled) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                startForegroundService(intent)
                            } else {
                                startService(intent)
                            }
                        } else {
                            stopService(intent)
                        }
                        result.success(null)
                    }
                    "setFlagSecure" -> {
                        val enabled = call.argument<Boolean>("enabled") ?: false
                        if (enabled) {
                            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        } else {
                            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                        }
                        result.success(null)
                    }
                    "getFilesDir" -> {
                        result.success(filesDir.absolutePath)
                    }
                    "confirmPresence" -> {
                        // Fail closed: require the device screen-lock credential (PIN / pattern /
                        // password / biometric) via KeyguardManager. Never returns `true` without it.
                        val reason = call.argument<String>("reason") ?: "ECHO"
                        if (pendingPresenceResult != null) {
                            result.success(false)
                        } else {
                            val km = getSystemService(KEYGUARD_SERVICE) as KeyguardManager
                            if (!km.isDeviceSecure) {
                                result.success(false)
                            } else {
                                @Suppress("DEPRECATION")
                                val intent = km.createConfirmDeviceCredentialIntent("ECHO", reason)
                                if (intent == null) {
                                    result.success(false)
                                } else {
                                    pendingPresenceResult = result
                                    @Suppress("DEPRECATION")
                                    startActivityForResult(intent, REQUEST_PRESENCE)
                                }
                            }
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    @Suppress("DEPRECATION")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        if (requestCode == REQUEST_PRESENCE) {
            pendingPresenceResult?.success(resultCode == RESULT_OK)
            pendingPresenceResult = null
            return
        }
        super.onActivityResult(requestCode, resultCode, data)
    }
}

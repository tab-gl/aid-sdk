#!/usr/bin/env node
/**
 * Signs in with flutter/example on a running Android emulator, through the real
 * browser, and checks that the callback comes back to the application.
 *
 *   node e2e/flutter-android/run.mjs app.apk
 *   node e2e/flutter-android/run.mjs app.apk --expect-lost-callback
 *
 * The second form is the negative control. It takes an application that sends
 * the callback to the CallbackActivity of flutter_web_auth_2, and passes only
 * if the sign-in is then lost when Android ends the process.
 */
import { execFileSync } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import { startProvider } from './provider.mjs';

const [apk, mode] = process.argv.slice(2);
const APP = 'com.example.ace_id_flutter_example';
const BROWSER = 'com.android.chrome';
const PORT = 8787;

const adb = (...args) => {
  try {
    return execFileSync('adb', args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], timeout: 120_000 });
  } catch (error) {
    // `pidof` and a few others report "nothing found" as a failure.
    return `${error.stdout ?? ''}${error.stderr ?? ''}`;
  }
};
const shell = (command) => adb('shell', command);

/** Poll until `probe` returns something truthy. */
async function until(what, probe, seconds = 60) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const value = await probe();
    if (value) return value;
    if (Date.now() > deadline) {
      throw new Error(`timed out waiting for ${what}; front: ${front()}; screen: ${JSON.stringify(screen().map((node) => node.text))}; ${dump}`);
    }
    await sleep(500);
  }
}

/** The start of the last answer of uiautomator, to explain an empty screen. */
let dump = '';

/** The labels on the screen with their centres. */
function screen() {
  const xml = shell('rm -f /sdcard/ui.xml; uiautomator dump /sdcard/ui.xml 2>&1; cat /sdcard/ui.xml');
  dump = xml.slice(0, 300);
  const nodes = [];
  for (const [node] of xml.matchAll(/<node [^>]*>/g)) {
    const attribute = (name) => new RegExp(` ${name}="([^"]*)"`).exec(node)?.[1] ?? '';
    const text = attribute('text') || attribute('content-desc');
    const [x1, y1, x2, y2] = (attribute('bounds').match(/\d+/g) ?? []).map(Number);
    if (text) nodes.push({ text, x: Math.round((x1 + x2) / 2), y: Math.round((y1 + y2) / 2) });
  }
  return nodes;
}

const find = (text) => screen().find((node) => node.text.includes(text));
const tap = ({ x, y }) => shell(`input tap ${x} ${y}`);
const pid = () => shell(`pidof ${APP}`).trim();
const front = () => /(?:topResumedActivity|mResumedActivity|ResumedActivity)[=:].*? ([\w.]+)\/[^ ]*/.exec(shell('dumpsys activity activities'))?.[1] ?? 'unknown';
const launch = () => shell(`am start -W -n ${APP}/.MainActivity`);

const SIGN_IN = 'Sign in with Ace ID';
const SIGNED_IN = 'Signed in as ada@example.com';

const provider = await startProvider(PORT);

/** Start the sign-in and wait until the page is open. */
async function openBrowser() {
  const seen = provider.requests.length;
  tap(await until('the sign-in button', () => find(SIGN_IN)));
  await until('the browser to load the sign-in page', () => provider.requests.slice(seen).includes('/authorize'));
  await until('the browser in front', () => front() === BROWSER);
  await until('the page on the screen', () => find('Continue'));
}

/** Tap the link of the page; the first tap can come before it is ready. */
async function approve() {
  for (let attempt = 0; attempt < 10 && front() === BROWSER; attempt++) {
    const link = find('Continue');
    if (link) tap(link);
    await sleep(2000);
  }
  await until('the application in front', () => front() === APP);
}

async function endProcess() {
  await until('the process to have started', pid);
  // `am kill` ends only what Android itself could end now.
  await until('the process to end', () => {
    shell(`am kill ${APP}`);
    return !pid();
  });
  if (front() !== BROWSER) throw new Error('the browser closed with the application');
}

/** The state of the application's activity, or `none` without a record. */
function activityState() {
  const record = shell('dumpsys activity activities').split(/\* Hist +#\d+: /).find((part) => part.startsWith('ActivityRecord{') && part.split('\n')[0].includes(`${APP}/`));
  return record ? /\bstate=(\w+)/.exec(record)?.[1] ?? 'unknown' : 'none';
}

/**
 * Turn on "Don't keep activities". Writing the setting is not enough: Android
 * is told about a change only by the switch of the developer options.
 */
async function destroyActivitiesInTheBackground() {
  const active = () => shell('settings get global always_finish_activities').trim() === '1';
  shell('settings put global development_settings_enabled 1');
  // The page is disabled until Settings has noticed that.
  adb('root');
  adb('wait-for-device');
  adb('reverse', `tcp:${PORT}`, `tcp:${PORT}`);
  shell("pm enable 'com.android.settings/com.android.settings.Settings$DevelopmentSettingsDashboardActivity'");
  shell('am start -W -a android.settings.SETTINGS');
  await sleep(5000);
  shell("am start -W -a android.settings.APPLICATION_DEVELOPMENT_SETTINGS --es ':settings:fragment_args_key' immediately_destroy_activities");
  await sleep(4000);
  for (let page = 0; page < 60 && !active(); page++) {
    const option = screen().find((node) => /^Don.*t keep activities$/.test(node.text));
    // The gesture area at the bottom edge would swallow the tap.
    if (option && option.y < 1900) {
      await sleep(1000);
      tap(find(option.text) ?? option);
      // A second tap would turn it off again, so give the first one time.
      for (let wait = 0; wait < 10 && !active(); wait++) await sleep(500);
    } else {
      shell('input swipe 540 1700 540 900 400');
      await sleep(1000);
    }
  }
  await until("the switch 'Don't keep activities'", active, 5);
}

const signedIn = () => until('the signed-in user', () => find(SIGNED_IN));

async function fresh() {
  shell(`am force-stop ${APP}`);
  shell(`am force-stop ${BROWSER}`);
  shell(`pm clear ${APP}`);
  // Android still ends the old task for a moment, and the new one with it.
  await sleep(4000);
  launch();
  await until('the sign-in button', () => {
    if (!pid()) launch();
    return find(SIGN_IN);
  }, 90);
}

const scenarios = {
  'completes a sign-in and restores it at the next start': async () => {
    await openBrowser();
    await approve();
    await signedIn();
    shell(`am force-stop ${APP}`);
    launch();
    await signedIn();
  },

  'completes a sign-in after Android ended the process': async () => {
    await openBrowser();
    const before = pid();
    await endProcess();
    await approve();
    await signedIn();
    if (pid() === before) throw new Error('the process was not replaced');
  },

  'cancels with the back button and can sign in again': async () => {
    await openBrowser();
    for (let attempt = 0; attempt < 5 && front() === BROWSER; attempt++) {
      shell('input keyevent KEYCODE_BACK');
      await sleep(1500);
    }
    await until('the sign-in button', () => find(SIGN_IN));
    await openBrowser();
    await approve();
    await signedIn();
  },

  'returns to the browser from the recent applications': async () => {
    await openBrowser();
    shell('input keyevent KEYCODE_HOME');
    await until('the launcher', () => front() !== BROWSER);
    shell('input keyevent KEYCODE_APP_SWITCH');
    await sleep(2000);
    shell('input keyevent KEYCODE_APP_SWITCH');
    await until('the browser in front', () => front() === BROWSER);
    await approve();
    await signedIn();
  },

  // The last one, because it changes how Android treats every application.
  'completes a sign-in after Android destroyed the activity': async () => {
    await destroyActivitiesInTheBackground();
    await fresh();
    await openBrowser();
    const before = pid();
    let state;
    for (let attempt = 0; attempt < 20; attempt++) {
      state = activityState();
      if (state === 'DESTROYED') break;
      await sleep(1000);
    }
    if (state !== 'DESTROYED') throw new Error(`the activity was not destroyed but ${state}`);
    if (pid() !== before) throw new Error('the process ended too, which another scenario covers');
    await approve();
    await signedIn();
  },
};

const control = {
  'loses the sign-in when the callback goes to CallbackActivity': async () => {
    await openBrowser();
    await endProcess();
    const seen = provider.requests.length;
    const followed = () => /START .*CallbackActivity/.test(shell('logcat -d -s ActivityTaskManager'));
    shell('logcat -c');
    for (let attempt = 0; attempt < 5 && !followed(); attempt++) {
      const link = find('Continue');
      if (link) tap(link);
      await sleep(2000);
    }
    await sleep(10_000);
    if (provider.requests.slice(seen).includes('/token') || find(SIGNED_IN)) {
      throw new Error('the sign-in completed, so this test cannot detect a lost callback');
    }
    if (!followed()) throw new Error('the link was never followed, so the control proves nothing');
  },
};

let failed = 0;
const passed = [];
try {
  adb('uninstall', APP);
  const installed = adb('install', '-r', apk);
  if (!installed.includes('Success')) throw new Error(`install failed: ${installed}`);
  adb('reverse', `tcp:${PORT}`, `tcp:${PORT}`);
  // A slow emulator reports that its launcher does not respond, above the
  // application. A crash of the application still fails the test.
  shell('settings put global hide_error_dialogs 1');
  shell('am broadcast -a android.intent.action.CLOSE_SYSTEM_DIALOGS');
  // Skip the first-run screens of Chrome.
  shell(`echo "chrome --disable-fre --no-default-browser-check --no-first-run" > /data/local/tmp/chrome-command-line`);
  shell(`am set-debug-app --persistent ${BROWSER}`);
  shell(`pm grant ${BROWSER} android.permission.POST_NOTIFICATIONS`);
  console.log(`Android ${shell('getprop ro.build.version.release').trim()}, ${/versionName=\S+/.exec(shell(`dumpsys package ${BROWSER}`))?.[0] ?? 'no Chrome'}`);

  for (const [name, run] of Object.entries(mode === '--expect-lost-callback' ? control : scenarios)) {
    try {
      shell('logcat -b all -c');
      await fresh();
      await run();
      console.log(`✓ ${name}`);
      passed.push(name);
    } catch (error) {
      failed++;
      console.log(`✗ ${name}: ${error.message}`);
      console.log(adb('logcat', '-d', '-b', 'crash', '-t', '25'));
      console.log(shell('logcat -d -s flutter ActivityTaskManager').split('\n').slice(-20).join('\n'));
    }
  }
} finally {
  provider.stop();
}
// Readable from the check, without the log.
if (process.env.GITHUB_ACTIONS) console.log(`::notice title=Android sign-in::Passed: ${passed.join('; ') || 'none'}. Failed: ${failed}.`);
process.exit(failed ? 1 : 0);

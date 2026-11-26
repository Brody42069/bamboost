'use strict';
/**
 * debloat.js — honest Windows debloat.
 *
 * Lists preinstalled Windows Store apps (Get-AppxPackage) with a plain-
 * English explanation of what each one does, whether it is safe to
 * remove, and what breaks if you do. The dictionary only covers apps
 * BamBoost actually knows — anything unknown is labelled "unknown app"
 * and is NOT offered for removal.
 *
 * Removal is one app at a time, only after the user confirms that exact
 * app, via the real uninstall path: Remove-AppxPackage for Store apps.
 * Never silent, never a batch wipe, never a Windows component.
 * (System components like the Store itself, Settings, or the shell are
 * never listed as removable.)
 */

const { execFile } = require('child_process');

function execFileP(file, args, timeoutMs) {
  return new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: timeoutMs || 60000 }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// name fragment -> { what, safe, breaks }
const DICTIONARY = {
  'Microsoft.3DBuilder': { what: 'A 3D model viewer and printer app Microsoft ships with Windows.', safe: true, breaks: 'Nothing. 3D files will open in another app if you have one.' },
  'Microsoft.WindowsMaps': { what: 'Maps app.', safe: true, breaks: 'Nothing — the Maps app just goes away.' },
  'Microsoft.ZuneMusic': { what: 'Groove Music / Media Player — plays local music files.', safe: true, breaks: 'Music files will open in another player. Media Player stays if you use the newer one.' },
  'Microsoft.ZuneVideo': { what: 'Movies & TV — plays local video files.', safe: true, breaks: 'Videos will open in another player.' },
  'Microsoft.SkypeApp': { what: 'Skype.', safe: true, breaks: 'Nothing if you do not use Skype.' },
  'Microsoft.Office.OneNote': { what: 'OneNote note-taking app.', safe: true, breaks: 'Your notes stay in your Microsoft account / OneDrive — only the app is removed.' },
  'Microsoft.MicrosoftSolitaireCollection': { what: 'Microsoft Solitaire games.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingNews': { what: 'News app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingWeather': { what: 'Weather app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.GetHelp': { what: 'Get Help support app.', safe: true, breaks: 'Nothing — support links still open in the browser.' },
  'Microsoft.Getstarted': { what: 'Tips app — the "get started with Windows" walkthrough.', safe: true, breaks: 'Nothing.' },
  'Microsoft.WindowsFeedbackHub': { what: 'Feedback Hub — sends feedback to Microsoft.', safe: true, breaks: 'Nothing.' },
  'Microsoft.MixedReality.Portal': { what: 'Mixed Reality Portal for VR headsets.', safe: true, breaks: 'Only matters if you use a Windows Mixed Reality headset.' },
  'Microsoft.XboxApp': { what: 'Xbox app for PC Game Pass and Xbox friends.', safe: true, breaks: 'You lose the Xbox app. Game Pass games already installed keep working, but you cannot manage them from the app.' },
  'Microsoft.XboxGamingOverlay': { what: 'Xbox Game Bar — the Win+G overlay for recording and performance.', safe: false, breaks: 'The Win+G Game Bar stops working. Keep this if you record gameplay or use the overlay.' },
  'Microsoft.XboxIdentityProvider': { what: 'Xbox sign-in support used by Xbox games.', safe: false, breaks: 'Xbox games may fail to sign in. Keep it if you play Xbox games on PC.' },
  'Microsoft.XboxSpeechToTextOverlay': { what: 'Xbox speech-to-text overlay.', safe: false, breaks: 'Xbox voice features stop working.' },
  'Microsoft.People': { what: 'People app — contacts.', safe: true, breaks: 'Nothing — contacts live in your Microsoft account.' },
  'Microsoft.WindowsCamera': { what: 'Camera app.', safe: false, breaks: 'The built-in Camera app goes away. Keep it if you use the webcam.' },
  'Microsoft.WindowsSoundRecorder': { what: 'Sound Recorder app.', safe: true, breaks: 'Nothing — recordings are just files.' },
  'Microsoft.WindowsAlarms': { what: 'Clock app — alarms, timer, stopwatch.', safe: true, breaks: 'Your alarms stop working. Keep it if you use alarms.' },
  'Microsoft.WindowsCalculator': { what: 'Calculator.', safe: true, breaks: 'Nothing — but most people keep it.' },
  'Microsoft.ScreenSketch': { what: 'Snipping Tool (screen capture).', safe: false, breaks: 'Win+Shift+S screenshots stop working. Keep it unless you use another screenshot tool.' },
  'Microsoft.YourPhone': { what: 'Phone Link — connects your Android phone to the PC.', safe: true, breaks: 'Phone Link stops working. Keep it if you use it.' },
  'Microsoft.OneDriveSync': { what: 'OneDrive.', safe: false, breaks: 'OneDrive sync stops. Only remove if you never use OneDrive and have moved your files out of it first.' },
  'Microsoft.MicrosoftStickyNotes': { what: 'Sticky Notes.', safe: true, breaks: 'Your notes are synced to your Microsoft account, but check they are synced before removing.' },
  'Microsoft.PowerAutomateDesktop': { what: 'Power Automate — automation flows.', safe: true, breaks: 'Any flows you built stop running.' },
  'Microsoft.Todos': { what: 'Microsoft To Do — task lists.', safe: true, breaks: 'Tasks stay in your Microsoft account; only the app goes.' },
  'Microsoft.Whiteboard': { what: 'Whiteboard — collaborative drawing board.', safe: true, breaks: 'Nothing unless you use Whiteboard boards.' },
  'MicrosoftTeams': { what: 'Microsoft Teams chat.', safe: true, breaks: 'Teams stops working on this PC — reinstall it if you need it for work or school.' },
  'Microsoft.OneConnect': { what: 'Mobile Plans — buy cellular data plans.', safe: true, breaks: 'Nothing unless you buy data plans through Windows.' },
  'Microsoft.Wallet': { what: 'Wallet app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingFinance': { what: 'Money/Finance app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingSports': { what: 'Sports app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingFoodAndDrink': { what: 'Food & Drink app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingTravel': { what: 'Travel app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.BingHealthAndFitness': { what: 'Health & Fitness app.', safe: true, breaks: 'Nothing.' },
  'Microsoft.Windows.Photos': { what: 'Photos app — the default photo viewer.', safe: false, breaks: 'Photos will open in another app, but the built-in editor goes away. Keep it unless you have another viewer.' },
  'Microsoft.WindowsStore': { what: 'Microsoft Store — where Windows apps come from.', safe: false, breaks: 'NEVER remove. App updates and Store apps break.' },
  'Microsoft.Windows.StartMenuExperienceHost': { what: 'Start menu.', safe: false, breaks: 'NEVER remove. The Start menu breaks.' },
  'Microsoft.Windows.ShellExperienceHost': { what: 'Windows shell (taskbar, notifications).', safe: false, breaks: 'NEVER remove. The taskbar and notifications break.' },
};

const NEVER_LIST = ['Microsoft.WindowsStore', 'Microsoft.Windows.StartMenuExperienceHost', 'Microsoft.Windows.ShellExperienceHost', 'Microsoft.Windows.Cortana', 'Microsoft.Windows.SecHealthUI'];

async function list() {
  if (process.platform !== 'win32') return { available: false, reason: 'Preinstalled Windows apps only exist on Windows.' };
  const ps = `Get-AppxPackage | Select-Object Name, PackageFullName | ConvertTo-Json -Depth 2 -Compress`;
  const { err, stdout } = await execFileP('powershell', ['-NoProfile', '-Command', ps], 60000);
  if (err) return { available: false, reason: 'Could not list installed Store apps.' };
  try {
    let arr = JSON.parse(stdout);
    if (!arr) return { available: true, apps: [] };
    if (!Array.isArray(arr)) arr = [arr];
    const apps = arr.map((a) => {
      const info = DICTIONARY[a.Name] || null;
      return {
        name: a.Name,
        packageFullName: a.PackageFullName,
        known: !!info,
        what: info ? info.what : 'BamBoost does not have a plain-English description for this app, so it will not offer to remove it.',
        safe: info ? info.safe : false,
        breaks: info ? info.breaks : 'Unknown — that is why it is not offered for removal.',
        removable: !!info && info.safe && !NEVER_LIST.includes(a.Name),
      };
    });
    return { available: true, apps };
  } catch (e) {
    return { available: false, reason: 'App list came back unreadable.' };
  }
}

async function remove(packageFullName, name) {
  // Every check below is platform-independent and runs first, so a bad
  // pair is refused on any platform instead of only once PowerShell runs.
  const info = DICTIONARY[name];
  if (!info || !info.safe || NEVER_LIST.includes(name)) {
    return { ok: false, error: `${name} is not offered for removal — it is either unknown or a Windows component.` };
  }
  // The safety check above is about `name`, so the destructive command
  // must remove a package that really is that app. A real PackageFullName
  // is "<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>", so it must
  // start with the checked name plus '_'. A mismatched pair (renderer
  // bug or tampered IPC argument) is refused, never deleted.
  if (!isMatchingPackage(name, packageFullName)) {
    return { ok: false, error: `Refused: "${packageFullName}" does not belong to "${name}" — nothing was removed.` };
  }
  if (process.platform !== 'win32') return { ok: false, error: 'This only works on Windows.' };
  // Belt and braces: the full name may only contain the characters a real
  // PackageFullName can contain, and any quote is doubled before it goes
  // into the PowerShell string, so it cannot break out of the quotes.
  const safeName = String(packageFullName).replace(/'/g, "''");
  const { err, stderr } = await execFileP('powershell', ['-NoProfile', '-Command', `Remove-AppxPackage -Package '${safeName}'`], 60000);
  if (err) return { ok: false, error: (stderr || 'Removal failed.').trim().slice(0, 300) };
  return { ok: true };
}

/** Does this PackageFullName really belong to this app name? */
function isMatchingPackage(name, packageFullName) {
  if (typeof name !== 'string' || typeof packageFullName !== 'string') return false;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(packageFullName)) return false;
  return packageFullName === name || packageFullName.startsWith(name + '_');
}

module.exports = { list, remove, DICTIONARY, isMatchingPackage };

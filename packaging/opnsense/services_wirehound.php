<?php
require_once('guiconfig.inc');
require_once('/usr/local/opnsense/scripts/Wirehound/settings.inc');

$lans = wh_lans($config['interfaces'] ?? []);
$defaults = ['storage' => 'local', 'eve' => '0', 'enabled' => '0', 'interface' => 'lan', 'port' => '8787', 'inspect' => '1', 'web' => 'https'];
$previous = $config['wirehound'] ?? null;
$settings = ($previous ?? []) + $defaults;
$mode = trim((string)@file_get_contents('/usr/local/etc/wirehound.web', false, null, 0, 16));
if (in_array($mode, ['http','viewer','https','password'], true)) { $settings['web'] = $mode; }
$effective = trim((string)@file_get_contents('/usr/local/etc/wirehound.options', false, null, 0, 32));
if (preg_match('/^([0-9]{4,5}) ([0-3])( geli)?$/D', $effective, $parts)) {
    $settings['port'] = $parts[1];
    $settings['inspect'] = $parts[2];
    $settings['storage'] = isset($parts[3]) ? 'geli' : 'local';
}
$cert = @file_get_contents('/usr/local/etc/wirehound-https/cert.pem', false, null, 0, 8192);
if (isset($_GET['certificate']) && $cert && openssl_x509_export($cert, $public)) {
    header('Content-Type: application/x-pem-file');
    header('Content-Disposition: attachment; filename="wirehound.pem"');
    echo $public;
    exit;
}
$errors = [];
$notice = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $candidate = [
        'storage' => $_POST['storage'] ?? $settings['storage'],
        'enabled' => $_POST['enabled'] ?? '0',
        'interface' => $_POST['interface'] ?? '',
        'port' => $_POST['port'] ?? '',
        'web' => $_POST['web'] ?? 'https',
        'eve' => isset($_POST['eve']) ? '1' : '0',
        'inspect' => $_POST['inspect'] ?? '0',
    ];
    if (isset($settings['verifier'])) { $candidate['verifier'] = $settings['verifier']; }
    if (($candidate['web'] ?? '') === 'password' && ($_POST['password'] ?? '') !== '') {
        try { $candidate['verifier'] = wh_password((string)$_POST['password']); }
        catch (Throwable $e) { $errors[] = $e->getMessage(); }
    }
    if ($errors || !wh_valid($candidate, $lans)) {
        $errors[] = gettext('Choose an enabled LAN with a static IPv4 network and a port from 1024 to 65535.');
    } else {
        $config['wirehound'] = $candidate;
        if (!is_array(write_config('Wirehound service settings'))) {
            $errors[] = gettext('Unable to save. Check configuration write access.');
        } else {
            try {
                $result = trim(configd_run('wirehound apply'));
            } catch (Throwable $e) {
                $result = 'UNKNOWN';
            }
            if ($result === 'APPLIED') {
                $settings = $candidate;
                $notice = $settings['enabled'] === '1' ?
                    gettext('Wirehound started. Open the dashboard below.') :
                    gettext('Wirehound stopped. Automatic startup is disabled.');
            } else {
                if ($previous === null) {
                    unset($config['wirehound']);
                } else {
                    $config['wirehound'] = $previous;
                }
                $messages = [
                    'SCOPE' => gettext('The existing history belongs to another interface or network. Back up and migrate the dataset before changing it.'),
                    'REVERTED' => gettext('Startup failed. Previous settings restored. Check the storage mount, port availability and service log.'),
                    'TRIAL' => gettext('Finish the supervised trial before changing settings.'),
                    'BUSY' => gettext('Another change is in progress. Refresh the page.'),
                ];
                $errors[] = $messages[$result] ?? gettext('Could not confirm the change. Check configd and the service state before continuing.');
                if (!is_array(write_config('Restore previous Wirehound settings'))) {
                    $errors[] = gettext('Configuration restore failed. Verify the saved settings before reboot.');
                }
            }
        }
    }
}
try {
    $status = trim(configd_run('wirehound status'));
} catch (Throwable $e) {
    $status = '';
}
$state = ['Wirehound running' => gettext('Running'), 'Wirehound stopped' => gettext('Stopped')][$status] ?? gettext('Status unavailable');
$escape = static fn($s) => htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$lanAddress = @file_get_contents('/usr/local/etc/wirehound-https/address', false, null, 0, 32);
$lanIP = explode('/', trim((string)$lanAddress))[0];
$lanURL = filter_var($lanIP, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? ($settings['web'] === 'http' ? 'http://' : 'https://') . $lanIP . ':' . (int)$settings['port'] . '/' : '';
include 'head.inc';
?>
<body>
<?php include 'fbegin.inc'; ?>
<section class="page-content-main">
<div class="container-fluid">
<?php if ($errors) { print_input_errors($errors); } elseif ($notice) { print_info_box($notice); } ?>
<style>
#wh-panel { max-width: 940px; margin: 16px auto; color: #1b3050; font-size: 14px; line-height: 1.55; overflow-wrap: anywhere; }
#wh-panel * { box-sizing: border-box; }
#wh-panel .wh-head, #wh-panel .wh-actions, #wh-panel .wh-brand {
    display: flex; flex-wrap: wrap; align-items: center; gap: 14px;
}
#wh-panel .wh-head { padding: 20px; border-radius: 12px; background: #112434; color: #edf6ff; }
#wh-panel .wh-brand { flex: 1 1 auto; flex-wrap: nowrap; min-width: 0; color: #b9cbd9; }
#wh-panel .wh-brand svg { flex-shrink: 0; }
#wh-panel h3 { margin: 0; color: #edf6ff; font-size: 21px; font-weight: 700; line-height: 1.5; }
#wh-panel .wh-status { padding: 4px 10px; border-radius: 5px; color: #ffe0ac; background: #473825; font: bold 13px/1.5 monospace; }
#wh-panel .wh-running { color: #61dfbc; background: #103f41; }
#wh-panel .wh-status::before { content: "■ "; }
#wh-panel .wh-card { margin: 16px 0; border: 1px solid #d9e4f0; border-radius: 12px; background: white; }
#wh-panel .wh-row { padding: 18px 20px; display: grid; align-items: center; gap: 12px 22px; grid-template-columns: minmax(0, 1fr) minmax(260px, 35%); }
#wh-panel .wh-row + .wh-row { border-top: 1px solid #d9e4f0; }
#wh-panel label, #wh-panel summary { display: block; color: #1b3050; font-weight: 700; cursor: pointer; margin: 0; }
#wh-panel p { margin: 4px 0 0; color: #495c76; }
#wh-panel .wh-row > :last-child { justify-self: end; }
#wh-panel .form-control, #wh-panel .wh-button {
    background: white; border: 1px solid #91a9c5; border-radius: 7px; padding: 8px 12px; min-height: 42px;
    box-shadow: none; color: inherit; font: inherit; min-width: 0; max-width: 100%;
}
#wh-panel .form-control { width: 100%; height: auto; }
/* OPNsense supplies a background arrow. Leave only the native select indicator. */
#wh-panel select.form-control {
    -webkit-appearance: menulist; appearance: auto; background-image: none !important;
    background-repeat: no-repeat; padding-inline-end: 1.5em; text-overflow: ellipsis;
}
#wh-panel .wh-button { font-weight: bold; text-align: center; text-decoration: none; }
#wh-panel .wh-head a { background: transparent; color: #edf6ff; }
#wh-panel button.wh-button { background: #007970; color: white; border-color: #007970; }
#wh-panel .wh-button:hover { background: #0b5956; color: white; }
#wh-panel :focus-visible { outline: 3px solid #328ee6; outline-offset: 3px; }
#wh-panel input[type=checkbox] { width: 22px; height: 22px; accent-color: #007970; margin: 10px; cursor: pointer; }
#wh-panel .wh-actions { background: white; padding: 16px 20px; border-radius: 12px; }
#wh-panel .wh-actions p { margin: 0 auto 0 0; flex: 1 1 320px; }
#wh-panel .wh-notes { padding: 16px 20px; }
#wh-panel .wh-notes a { color: #00655f; text-decoration: underline; }
#wh-panel code { white-space: normal; overflow-wrap: anywhere; }
#wh-panel summary { display: list-item; color: #00655f; margin-top: 6px; font-weight: 500; }
@media (max-width: 820px) {
    #wh-panel .wh-row { grid-template-columns: minmax(0, 1fr); }
    #wh-panel .wh-row > :last-child { justify-self: start; }
    #wh-panel .wh-row:has(input[type=checkbox]) { grid-template-columns: minmax(0, 1fr) auto; }
    #wh-panel .wh-head, #wh-panel .wh-row, #wh-panel .wh-actions, #wh-panel .wh-notes { padding: 14px; }
    #wh-panel .wh-button { flex: 1 1 auto; }
}
@media (max-width: 500px) {
    #wh-panel .wh-brand { flex-basis: 100%; }
    #wh-panel .wh-brand svg { width: 38px; }
}
</style>
<div id="wh-panel">
<div class="wh-head">
<div class="wh-brand">
<svg width="52" height="44" aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 20" shape-rendering="crispEdges">
<path fill="#ffb65c" d="M3 2h5V0h7v2h2v3h2v3h5v5h-2v2h-4v2h-6v3H4v-7H1V5h2z"/>
<path fill="#c56a3a" d="M3 2h6v3h2v8H9v2H3v-2H1V5h2z"/>
<path fill="#ffe7c0" d="M13 10h8V8h3v5h-2v2h-5v2h-6v-4h2z"/>
<path fill="#161c28" d="M14 5h2v3h-2zM21 8h3v3h-3zM17 12h2v1h3v2h-5z"/>
<path fill="#61dfbc" d="M3 16h10v3H3z"/></svg>

<div><h3>Wirehound</h3><?= gettext('Local network monitor · Heavy profile') ?></div>
</div>
<span class="wh-status<?= $status === 'Wirehound running' ? ' wh-running' : '' ?>"><?= $escape($state) ?></span>
<?php if ($lanURL): ?>
<a class="wh-button" href="<?= $escape($lanURL) ?>" target="_blank" rel="noopener noreferrer"><?= gettext('Open dashboard') ?> <span aria-hidden="true">↗</span></a>
<?php endif; ?>
</div>
<form method="post" action="/services_wirehound.php">
<div class="wh-card">
<div class="wh-row">
<div>
<label for="wh-enabled"><?= gettext('Enable Wirehound now and at boot') ?></label>
<p><?= gettext('No packet recording or automatic downloads.') ?></p>
</div>
<input type="checkbox" id="wh-enabled" name="enabled" value="1" <?= $settings['enabled'] === '1' ? 'checked' : '' ?>>
</div>
<div class="wh-row">
<div>
<label for="wh-interface"><?= gettext('Monitored LAN and local network') ?></label>
<p><?= gettext('Existing history stays tied to this interface and network.') ?></p>
</div>
<select class="form-control" id="wh-interface" name="interface">
<?php if (!isset($lans[$settings['interface']])): ?><option value=""><?= gettext('Choose a static IPv4 LAN') ?></option><?php endif; ?>
<?php foreach ($lans as $key => $lan): ?>
<option value="<?= $escape($key) ?>" <?= $key === $settings['interface'] ? 'selected' : '' ?>><?= $escape($lan['label']) ?></option>
<?php endforeach; ?>
</select>
</div>
<div class="wh-row">
<div>
<label for="wh-port"><?= gettext('Dashboard port') ?></label>
<p><?= $lanURL ? gettext('Choose a LAN dashboard port from 1024 to 65535.') : gettext('Loopback only. Forward this port over SSH and open the local address below. This leaves the OPNsense web GUI unchanged.') ?></p>
</div>
<input class="form-control" style="max-width:12em" type="number" required min="1024" max="65535" id="wh-port" name="port" value="<?= $escape($settings['port']) ?>">
</div>
<?php if ($lanURL): ?>
<div class="wh-row">
<div>
<label for="wh-web"><?= gettext('LAN dashboard access') ?></label>
<p><?= gettext('Shared modes let everyone on the allowed LAN see traffic and change dashboard settings, rules, and updates. HTTP is unencrypted.') ?></p>
</div>
<select class="form-control" id="wh-web" name="web">
<?php foreach (['https'=>'HTTPS · sign-in required','viewer'=>'HTTPS · shared settings','http'=>'HTTP · shared settings','password'=>'HTTPS · dashboard password'] as $id=>$label): ?>
<option value="<?= $id ?>" <?= $settings['web']===$id?'selected':'' ?>><?= $escape($label) ?></option>
<?php endforeach; ?>
</select>
</div>
<div class="wh-row">
<div>
<label for="wh-password"><?= gettext('Dashboard password') ?></label>
<p><?= gettext('For HTTPS · dashboard password, use at least 12 characters. This login is separate from OPNsense. Leave blank to keep your current password.') ?></p>
</div>
<input class="form-control" id="wh-password" name="password" type="password" autocomplete="new-password" maxlength="128">
</div>
<?php endif; ?>
</div>
<div class="wh-card">
<div class="wh-row">
<div>
<label for="wh-storage"><?= gettext('History location') ?></label>
<p id="wh-storage-cost"><?= gettext('Changing location leaves existing history in place. Unlock and mount GELI at /mnt/wirehound before starting. Wirehound stops if the volume is unavailable.') ?></p>
<details><summary><?= gettext('GELI requirements and performance') ?></summary>
<p><?= gettext('Use a dedicated GELI UFS volume. In the OPNsense VM, encryption added 6% to workload time, 5% to CPU time, and 11% to slower writes (95th percentile). Without AES acceleration the cost may be higher. Results vary by hardware.') ?></p>
</details>
</div>
<select class="form-control" id="wh-storage" name="storage" aria-describedby="wh-storage-cost">
<option value="local" <?= $settings['storage'] === 'local' ? 'selected' : '' ?>><?= gettext('Local data directory') ?></option>
<option value="geli" <?= $settings['storage'] === 'geli' ? 'selected' : '' ?>><?= gettext('Encrypted GELI volume') ?></option>
</select>
</div>
<div class="wh-row">
<div>
<label for="inspect"><?= gettext('Wirehound plugin access') ?></label>
<p><?= gettext('Install and enable plugins in Wirehound Settings. Full inspection restores previously enabled engines.') ?></p>
<details><summary><?= gettext('Compare inspection modes') ?></summary>
<p><?= gettext('Applications + nDPI uses 96-byte bulk headers and up to 2 KiB for discovery and handshakes. Applications only keeps 96-byte headers and selects up to 2 KiB for names and QUIC handshakes. All plugins permits 16 KiB copies.') ?></p>
</details>
</div>
<select class="form-control" id="inspect" name="inspect">
<?php foreach (['0'=>'Off', '2'=>'Applications only · lightweight', '3'=>'Applications + nDPI · sampled', '1'=>'All plugins · full inspection'] as $value=>$label): ?>
<option value="<?= $value ?>" <?= $settings['inspect'] === (string)$value ? 'selected' : '' ?>><?= gettext($label) ?></option>
<?php endforeach; ?>
</select>
</div>
<div class="wh-row">
<div>
<label for="wh-eve"><?= gettext('Receive local Suricata alerts') ?></label>
<p><?= gettext('Listen on 127.0.0.1 UDP 5514 for EVE alerts. Configure the syslog target separately. This leaves IDS rules unchanged.') ?></p>
</div>
<input type="checkbox" id="wh-eve" name="eve" value="1" <?= ($settings['eve'] ?? '0') === '1' ? 'checked' : '' ?>>
</div>
</div>
<div class="wh-actions">
<p><?= gettext('Applying enabled settings restarts the collector and briefly interrupts monitoring.') ?></p>
<a class="wh-button" href="/services_wirehound.php"><?= gettext('Refresh') ?></a>
<button type="submit" class="wh-button"><?= gettext('Save and apply') ?></button>
</div>
</form>
<div class="wh-card wh-notes">
<strong><?= gettext('Dashboard and alerts') ?></strong>
<?php if ($lanURL): ?>
<?php if ($cert && $settings['web'] !== 'http'): ?>
<p><a href="?certificate=1">Download public certificate</a> · SHA-256 <code><?= $escape(openssl_x509_fingerprint($cert, 'sha256')) ?></code></p>
<p>Verify this fingerprint in OPNsense before trusting the certificate on a device. Some phones require a certificate issued by a trusted CA.</p>
<?php endif; ?>
<?php else: ?>
<p><code>http://127.0.0.1:<?= $escape($settings['port']) ?>/</code></p>
<p><?= gettext('After forwarding the port, use the one-time code in the root-only file') ?> <code>/var/run/wirehound/access.txt</code>.</p>
<?php endif; ?>
<p><?= gettext('Manage local alerts and signatures in Wirehound. External notification delivery is disabled in direct monitor mode.') ?></p>
</div>
</div>
</div>
</section>
<?php include 'foot.inc'; ?>

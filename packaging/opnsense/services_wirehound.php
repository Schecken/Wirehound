<?php
require_once('guiconfig.inc');
require_once('/usr/local/opnsense/scripts/Wirehound/settings.inc');

$lans = wh_lans($config['interfaces'] ?? []);
$defaults = ['eve' => '0', 'enabled' => '0', 'interface' => 'lan', 'port' => '8787', 'inspect' => '1', 'web' => 'https'];
$previous = $config['wirehound'] ?? null;
$settings = ($previous ?? []) + $defaults;
$mode = trim((string)@file_get_contents('/usr/local/etc/wirehound.web', false, null, 0, 16));
if (in_array($mode, ['http','viewer','https','password'], true)) { $settings['web'] = $mode; }
$effective = trim((string)@file_get_contents('/usr/local/etc/wirehound.options', false, null, 0, 32));
if (preg_match('/^([0-9]{4,5}) ([0-3])$/D', $effective, $parts)) {
    $settings['port'] = $parts[1];
    $settings['inspect'] = $parts[2];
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
                    'REVERTED' => gettext('Startup failed. Previous settings restored. Check port availability and the service log.'),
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
<div class="content-box" style="padding:1.5em">
<h3><svg width="25" height="22" viewBox="0 0 13 11" aria-hidden="true" shape-rendering="crispEdges"><path fill="#14796b" d="M1 0h3v2h5V0h3v7h-2v2H8v2H5V9H3V7H1z"/><path fill="white" d="M3 4h2v2H3zm5 0h2v2H8zM5 7h3v1H5z"/></svg> Wirehound <small><?= $escape($state) ?></small></h3>
<p><?= gettext('Heavy profile · Local storage · No packet recording or automatic downloads') ?></p>
<form method="post" action="/services_wirehound.php">
<div class="checkbox"><label><input type="checkbox" name="enabled" value="1" <?= $settings['enabled'] === '1' ? 'checked' : '' ?>> <?= gettext('Enable Wirehound now and at boot') ?></label></div>
<div class="form-group">
<label for="wh-interface"><?= gettext('Monitored LAN and local network') ?></label>
<select class="form-control" id="wh-interface" name="interface">
<?php if (!isset($lans[$settings['interface']])): ?><option value=""><?= gettext('Choose a static IPv4 LAN') ?></option><?php endif; ?>
<?php foreach ($lans as $key => $lan): ?>
<option value="<?= $escape($key) ?>" <?= $key === $settings['interface'] ? 'selected' : '' ?>><?= $escape($lan['label']) ?></option>
<?php endforeach; ?>
</select>
<p class="help-block"><?= gettext('The network comes from the assigned interface. Existing history stays tied to that selection.') ?></p>
</div>
<div class="form-group">
<label for="wh-port"><?= gettext('Wirehound web GUI port') ?></label>
<input class="form-control" style="max-width:12em" type="number" required min="1024" max="65535" id="wh-port" name="port" value="<?= $escape($settings['port']) ?>">
<p class="help-block"><?= $lanURL ? gettext('The selected protocol applies only to the LAN dashboard.') : gettext('Loopback only. Forward this port over SSH and open the local address below. This leaves the OPNsense web GUI unchanged.') ?></p>
</div>
<?php if ($lanURL): ?>
<label for="wh-web"><?= gettext('LAN dashboard access') ?></label>
<select class="form-control" id="wh-web" name="web">
<?php foreach (['https'=>'HTTPS · sign-in required','viewer'=>'HTTPS · shared settings','http'=>'HTTP · shared settings','password'=>'HTTPS · dashboard password'] as $id=>$label): ?>
<option value="<?= $id ?>" <?= $settings['web']===$id?'selected':'' ?>><?= $escape($label) ?></option>
<?php endforeach; ?>
</select>
<label for="wh-password"><?= gettext('Dashboard password') ?></label>
<input class="form-control" id="wh-password" name="password" type="password" autocomplete="new-password" maxlength="128" placeholder="Leave blank to keep the existing password">
<p class="help-block"><?= gettext('Choose HTTPS · dashboard password to require a login. Set at least 12 characters. This password is separate from OPNsense. A local HTTPS certificate may need to be trusted on your device.') ?></p>
<p class="help-block"><?= gettext('Shared modes let everyone on the allowed LAN see traffic and change dashboard settings, rules and updates. HTTP is unencrypted.') ?></p>
<?php endif; ?>
<label for="inspect"><?= gettext('Wirehound plugin access') ?></label>
<select class="form-control" id="inspect" name="inspect">
<?php foreach (['0'=>'Off', '2'=>'Applications only · lightweight', '3'=>'Applications + nDPI · sampled', '1'=>'All plugins · full inspection'] as $value=>$label): ?>
<option value="<?= $value ?>" <?= $settings['inspect'] === (string)$value ? 'selected' : '' ?>><?= gettext($label) ?></option>
<?php endforeach; ?>
</select>
<label><input type="checkbox" name="eve" value="1" <?= ($settings['eve'] ?? '0') === '1' ? 'checked' : '' ?>> <?= gettext('Receive local Suricata alerts') ?></label>
<p class="help-block"><?= gettext('Listen on 127.0.0.1 UDP 5514 for EVE alerts. Configure the syslog target separately. This leaves IDS rules unchanged.') ?></p>

<p class="help-block"><?= gettext('Applications + nDPI uses 96-byte bulk headers and up to 2 KiB for discovery and handshakes. Applications only keeps 96-byte headers and selects up to 2 KiB for names and QUIC handshakes. All plugins permits 16 KiB copies and restores previously enabled engines. Install and enable from Wirehound Settings.') ?></p>
<button type="submit" class="btn btn-primary"><?= gettext('Save and apply') ?></button>
<span class="help-block"><?= gettext('Applying enabled settings restarts the collector and briefly interrupts monitoring.') ?></span>
</form>
<hr>
<h4><?= gettext('Dashboard and alerts') ?></h4>
<?php if ($lanURL): ?>
<p><a class="btn btn-primary" href="<?= $escape($lanURL) ?>" target="_blank" rel="noopener noreferrer"><?= gettext('Open Wirehound dashboard') ?></a></p>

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
</section>
<?php include 'foot.inc'; ?>

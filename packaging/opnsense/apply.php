<?php
if (PHP_SAPI !== 'cli') {
    exit(64);
}
umask(0077);
if (($argv[1] ?? '') === 'grant') {
    $key = trim((string)@file_get_contents('/usr/local/etc/wirehound-https/grant.key', false, null, 0, 66));
    if (!preg_match('/^[a-f0-9]{64}$/D', $key)) { exit(1); }
    $msg = time() . '.' . bin2hex(random_bytes(16));
    echo $msg . '.' . hash_hmac('sha256', $msg, hex2bin($key)), "\n";
    exit;
}
require_once('config.inc');
require_once(__DIR__ . '/settings.inc');
$lock = fopen('/var/run/wirehound-apply.lock', 'ce');
if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
    exit("BUSY\n");
}
$trial = '/var/run/wirehound-trial/status';
if (file_exists($trial) && trim(file_get_contents($trial)) !== 'confirmed') {
    exit("TRIAL\n");
}
$settings = $config['wirehound'] ?? [];
echo wh_apply($settings, wh_lans($config['interfaces'] ?? []), '/usr/local/etc', function ($action) {
    if (!in_array($action, ['start', 'stop', 'status'], true)) {
        return false;
    }
    exec('/usr/local/etc/rc.d/wirehound ' . $action . ' </dev/null >/dev/null 2>&1', $output, $status);
    return $status === 0;
}), "\n";

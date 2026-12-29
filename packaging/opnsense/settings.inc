<?php
// Only static, enabled, assigned LAN interfaces. Resolve device names on the
// appliance, never from an input field. Never fall back to the WAN.
function wh_lans(array $interfaces): array
{
    $out = [];
    foreach ($interfaces as $id => $if) {
        if (!preg_match('/^(lan|opt[0-9]+)$/D', $id) || !isset($if['enable']) ||
            !preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$/D', $if['if'] ?? '') ||
            !filter_var($if['ipaddr'] ?? '', FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ||
            !preg_match('/^([1-9]|[12][0-9]|3[0-2])$/D', $if['subnet'] ?? '')) {
            continue;
        }
        $prefix = long2ip(ip2long($if['ipaddr']) & (-1 << (32 - $if['subnet']))) . '/' . $if['subnet'];
        $out[$id] = ['device' => $if['if'], 'network' => $prefix,
            'label' => ($if['descr'] ?? strtoupper($id)) . ' · ' . $if['if'] . ' · ' . $prefix];
    }
    return $out;
}

function wh_valid(array $s, array $lans): bool
{
    return is_string($s['port'] ?? null) && preg_match('/^[1-9][0-9]{3,4}$/D', $s['port']) &&
        (int)$s['port'] >= 1024 && (int)$s['port'] <= 65535 &&
        in_array($s['storage'] ?? 'local', ['local', 'geli'], true) &&
        in_array($s['eve'] ?? '0',['0','1'],true) &&
        in_array($s['enabled'] ?? null, ['0', '1'], true) &&
        in_array($s['inspect'] ?? null, ['0', '1', '2', '3'], true) &&
        in_array($s['web'] ?? 'https', ['https','viewer','http','password'], true) &&
        (($s['web'] ?? '') !== 'password' || (is_string($s['verifier'] ?? null) && preg_match('/^[a-f0-9]{96}$/D', $s['verifier']))) &&
        is_string($s['interface'] ?? null) &&
        ($s['enabled'] === '0' || isset($lans[$s['interface']]));
}

function wh_replace(string $path, ?string $value): void
{
    if ($value === null) {
        if (file_exists($path) && !unlink($path)) {
            throw new RuntimeException('remove');
        }
        return;
    }
    $temp = tempnam(dirname($path), '.wh-');
    try {
        if (!$temp || dirname($temp) !== dirname($path) ||
            file_put_contents($temp, $value) !== strlen($value) || !rename($temp, $path)) {
            throw new RuntimeException('write');
        }
    } finally {
        if ($temp && file_exists($temp)) {
            unlink($temp);
        }
    }
}

// Only called by the fixed configd action or the isolated test harness.
function wh_apply(array $s, array $lans, string $dir, callable $service): string
{
    if (!wh_valid($s, $lans)) {
        return 'INVALID';
    }
    $lan = "$dir/wirehound.lan";
    $options = "$dir/wirehound.options";
    $marker = "$dir/wirehound.enabled";
    $before = [];
    foreach ([$lan, $options, $marker, "$dir/wirehound.web", "$dir/wirehound.eve", "$dir/wirehound.verifier"] as $path) {
        if (is_link($path) || (file_exists($path) && (!is_file($path) || filesize($path) > 128))) {
            return 'INVALID';
        }
        $before[$path] = file_exists($path) ? file_get_contents($path) : null;
        if ($before[$path] === false) {
            return 'INVALID';
        }
    }
    $enabled = $s['enabled'] === '1';
    $target = $lans[$s['interface']] ?? null;
    $line = $target ? $target['device'] . ' ' . $target['network'] . "\n" : null;
    if ($enabled && $before[$lan] !== null && trim($before[$lan]) !== trim($line)) {
        return 'SCOPE';
    }
    $running = $service('status');
    if (!$service('stop')) {
        return 'STOP_FAILED';
    }
    try {
        wh_replace($marker, null);
        wh_replace("$dir/wirehound.verifier", isset($s['verifier']) ? $s['verifier'] . "\n" : null);
        wh_replace("$dir/wirehound.web", ($s['web'] ?? 'https') . "\n");
        wh_replace("$dir/wirehound.eve", ($s['eve'] ?? '0') === '1' ? "1\n" : null);
        $storage = ($s['storage'] ?? 'local') === 'geli' ? ' geli' : '';
        wh_replace($options, $s['port'] . ' ' . $s['inspect'] . $storage . "\n");
        if ($enabled) {
            wh_replace($lan, $line);
            if (!$service('start') || !$service('status')) {
                throw new RuntimeException('start');
            }
            wh_replace($marker, "yes\n");
        }
        return 'APPLIED';
    } catch (Throwable $error) {
        try {
            if (!$service('stop')) {
                return 'RECOVERY';
            }
            foreach ($before as $path => $value) {
                wh_replace($path, $value);
            }
            if ($running && (!$service('start') || !$service('status'))) {
                return 'RECOVERY';
            }
            return 'REVERTED';
        } catch (Throwable $ignored) {
            return 'RECOVERY';
        }
    }
}

// The password crosses stdin only. Return the existing verifier format.
function wh_password(string $password): string
{
    $pipes = [];
    $proc = proc_open(['/usr/local/sbin/wirehound', 'dashboard-verifier'],
        [0 => ['pipe','r'], 1 => ['pipe','w'], 2 => ['file','/dev/null','w']], $pipes);
    if (!is_resource($proc)) { throw new RuntimeException('Password could not be saved.'); }
    fwrite($pipes[0], $password);
    fclose($pipes[0]);
    $value = stream_get_contents($pipes[1], 98);
    fclose($pipes[1]);
    if (proc_close($proc) !== 0 || !preg_match('/^[a-f0-9]{96}$/D', $value)) {
        throw new RuntimeException('Use at least 12 characters and at most 128 bytes.');
    }
    return $value;
}

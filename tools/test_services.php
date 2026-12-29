<?php
// Offline service contract. No access to the system configuration or rc.d.
require_once(__DIR__ . '/../packaging/opnsense/settings.inc');
function check_wh($ok, $reason) {
    if (!$ok) {
        throw new RuntimeException($reason);
    }
}
umask(0077);
// FreeBSD may expose the temporary directory through a symlink.
$temp = realpath(sys_get_temp_dir());
check_wh($temp !== false, 'temporary directory');
$dir = $temp . '/wh-' . bin2hex(random_bytes(10));
mkdir($dir);
try {
    $if = ['enable' => '', 'if' => 'em1', 'ipaddr' => '192.0.2.129', 'subnet' => '25'];
    $lans = wh_lans(['wan' => $if, 'lan' => $if,
        'opt1' => ['ipaddr' => 'dhcp'] + $if, 'opt2' => ['if' => 'invalid name'] + $if,
        'opt3' => ['if' => 'vlan03', 'subnet' => '24'] + $if]);
    check_wh(array_keys($lans) === ['lan', 'opt3'] && $lans['lan']['network'] === '192.0.2.128/25', 'scope');
    $s = ['enabled' => '1', 'port' => '8787', 'inspect' => '1', 'interface' => 'lan'];
    $running = false;
    $changes = 0;
    $service = function ($action) use ($dir, &$running, &$changes) {
        if ($action === 'status') {
            return $running;
        }
        $changes++;
        if ($action === 'stop') {
            $running = false;
            return true;
        }
        // Simulate a port conflict on restart.
        return $running = !str_starts_with(file_get_contents("$dir/wirehound.options"), '9999 ');
    };
    foreach (['22', '0', '1023', '65536', ' 8787', '9999x', '01024', "8787\n", ['42']] as $value) {
        check_wh(wh_apply(['port' => $value] + $s, $lans, $dir, $service) === 'INVALID', 'port');
    }
    foreach ([['storage'=>'other'], ['storage'=>['geli']], ['web'=>'insecure'], ['enabled' => 'yes'], ['inspect' => ['1']], ['interface' => 'wan'], ['interface' => '../lan']] as $bad) {
        check_wh(wh_apply($bad + $s, $lans, $dir, $service) === 'INVALID', 'bad input');
    }
    check_wh(!$changes, 'invalid input touched service');
    check_wh(wh_apply($s, $lans, $dir, $service) === 'APPLIED' && $running, 'enable');
    check_wh(wh_apply(["eve"=>"1"] + $s,$lans,$dir,$service) === "APPLIED" && is_file("$dir/wirehound.eve"), "local receiver");
    check_wh(wh_apply($s,$lans,$dir,$service) === "APPLIED" && !is_file("$dir/wirehound.eve"), "receiver off");
    check_wh(file_get_contents("$dir/wirehound.lan") === "em1 192.0.2.128/25\n", 'lan file');
    check_wh(is_file("$dir/wirehound.enabled"), 'boot');
    check_wh(wh_apply(['storage'=>'geli'] + $s, $lans, $dir, $service) === 'APPLIED' &&
        trim(file_get_contents("$dir/wirehound.options")) === '8787 1 geli', 'encrypted volume');
    check_wh(wh_apply(['port'=>'9999'] + $s, $lans, $dir, $service) === 'REVERTED' &&
        trim(file_get_contents("$dir/wirehound.options")) === '8787 1 geli', 'retained encryption after failed switch');
    $s['inspect'] = '2';
    check_wh(wh_apply($s, $lans, $dir, $service) === 'APPLIED' && trim(file_get_contents("$dir/wirehound.options")) === '8787 2', 'apps only');
    $s['inspect'] = '3';
    check_wh(wh_apply($s, $lans, $dir, $service) === 'APPLIED' && trim(file_get_contents("$dir/wirehound.options")) === '8787 3', 'apps and ndpi');
    $s['inspect'] = '0';
    $s['port'] = '1024';
    $s['web'] = 'http';
    check_wh(wh_apply($s, $lans, $dir, $service) === 'APPLIED' && $running, 'change');
    check_wh(wh_apply(['port' => '9999', 'web'=>'viewer'] + $s, $lans, $dir, $service) === 'REVERTED' && $running, 'rollback');
    check_wh(trim(file_get_contents("$dir/wirehound.web")) === 'http','web restore');
    check_wh(file_get_contents("$dir/wirehound.options") === "1024 0\n", 'option restore');
    check_wh(wh_apply(['interface' => 'opt3'] + $s, $lans, $dir, $service) === 'SCOPE' && $running, 'scope guard');
    check_wh(wh_apply(['enabled' => '0'] + $s, [], $dir, $service) === 'APPLIED' && !$running, 'disable missing LAN');
    check_wh(!is_file("$dir/wirehound.enabled"), 'disabled boot');
    check_wh(!wh_valid(['web'=>'password'] + $s, $lans), 'password requires verifier');
    $secured = ['web'=>'password','verifier'=>str_repeat('a',96)] + $s;
    check_wh(wh_apply($secured, $lans, $dir, $service) === 'APPLIED', 'password apply');
    check_wh(trim(file_get_contents("$dir/wirehound.verifier")) === str_repeat('a',96), 'private verifier');
    check_wh((fileperms("$dir/wirehound.verifier") & 0077) === 0, 'verifier permissions');
    check_wh(wh_apply(['port'=>'9999'] + $secured, $lans, $dir, $service) === 'REVERTED', 'password rollback');
    check_wh(trim(file_get_contents("$dir/wirehound.web")) === 'password', 'password mode restored');
    echo "PASS validation, enable, port, inspection, rollback, scope guard, disable\n";
} finally {
    foreach (glob("$dir/wirehound.*") as $file) {
        unlink($file);
    }
    rmdir($dir);
}

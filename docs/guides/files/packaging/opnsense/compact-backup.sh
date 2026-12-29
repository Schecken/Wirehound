#!/bin/sh
# Run as root on OPNsense. Only confirmed, private upgrade snapshots qualify.
# sh compact-backup.sh dry-run|prepare|finish|verify OLDER_STAGE NEWER_STAGE DB_SHA256 DB_BYTES
# sh compact-backup.sh inventory|publish STAGE [STAGE ...]
# Pin the older database digest and size from a trusted recovery record.
# Prepare retains the original. Finish compares every byte again before unlinking it.
# After interrupted preparation, retry prepare with the same pins. It can fill
# missing metadata for a verified .zst only while the original is still present.
# Inventory reads metadata, not database contents. It accepts legacy compressed
# copies with the original saved/manifest.json, a bare SHA-256 and RESTORE.txt.
# OriginalBytes is null when any legacy note omits the exact original size.
set -eu
umask 077
export PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin
service=$(id -u wirehound); [ "$service" -gt 0 ] || exit 77
exec php -n -d display_errors=0 -d log_errors=0 -d memory_limit=32M -- "$(id -u)" "$service" "$@" <<'PHP'
<?php
const OWNER = 0;
const STAGE = '/var/tmp';
const RUN = '/var/run';
const DB = 'wirehound.db';
const LIMIT = 2147483648;  // Heavy metadata limit.
const SIDE = ['wirehound.toml'=>65536, 'policy.json'=>65536, 'wirehound.rules'=>262144,
    'suricata.rules'=>8388608, 'device-icons.json'=>131072, 'updates.json'=>2048,
    'directory.json'=>12582912, 'drop_v4.json'=>4194304];

class Refusal extends RuntimeException {}
function requireOK($ok, $reason) {
    if (!$ok) throw new Refusal($reason);
}
function info($path) {
    clearstatcache(true, $path);
    return @lstat($path);
}
function directory($path, $uid=OWNER, $perms=0700) {
    $s=info($path);
    requireOK($s && $s['mode']===(0040000|$perms) && $s['uid']===$uid && realpath($path)===$path,
        'Unexpected directory, permissions or owner.');
}
function regular($path, $limit, $uid=OWNER, $perms=0600) {
    $s=info($path);
    requireOK($s && $s['mode']===(0100000|$perms) && $s['uid']===$uid && $s['nlink']===1
        && $s['size']>0 && $s['size']<=$limit, 'Missing, linked, oversized or unsafe file.');
    return array_intersect_key($s, array_flip(['dev','ino','size','uid','mode','mtime','ctime']));
}
function readSmall($path, $limit, $uid=OWNER, $perms=0600) {
    $s=regular($path, $limit, $uid, $perms);
    $text=file_get_contents($path, false, null, 0, $limit+1);
    requireOK(is_string($text) && strlen($text)===$s['size'], 'Metadata read failed.');
    return $text;
}
function guardLock() {
    // Share the settings and upgrade lock. Read-only operations never create it.
    $path=RUN.'/wirehound-apply.lock';
    $s=info($path);
    requireOK($s && $s['uid']===OWNER && $s['nlink']===1 && ($s['mode']&0170022)===0100000,
        'Missing or unsafe upgrade lock.');
    $f=fopen($path, 'rb');
    requireOK($f && flock($f,LOCK_EX|LOCK_NB), 'An upgrade or settings change is active.');
    foreach (['wirehound-trial/status','wirehound-upgrade/state'] as $name) {
        $path=RUN.'/'.$name;
        if (info($path)) {
            $s=info($path);
            requireOK($s['uid']===OWNER && ($s['mode']&0170022)===0100000 && $s['size']<=32
                && trim(file_get_contents($path,false,null,0,33))==='confirmed', 'Unconfirmed trial or upgrade.');
        }
    }
    return $f;
}
function digest($path, $sha) {
    requireOK(hash_file('sha256',$path)===$sha, 'Checksum mismatch.');
}
function snapshot($stage, $checkSideFiles, $allowResume=false) {
    requireOK(dirname($stage)===STAGE && preg_match('/^wh([1-9][0-9]{2})\.[A-Za-z0-9]{8}$/D',basename($stage),$m),
        'Expected an explicit upgrade staging directory.');
    directory($stage);
    requireOK(readSmall("$stage/state",32)==="confirmed\n", 'Snapshot is not confirmed.');
    $root=rtrim(readSmall("$stage/recovery.path",256),"\n");
    requireOK(dirname($root)===STAGE && preg_match('/^wh'.$m[1].'bak\.[A-Za-z0-9]{8}$/D',basename($root)),
        'Snapshot does not match its stage.');
    directory($root);
    $saved="$root/saved";
    directory($saved,SERVICE);
    $raw=readSmall("$saved/manifest.json",2048,SERVICE);
    $files=json_decode($raw,true);
    requireOK(isset($files[DB],$files['wirehound.toml']) && json_encode($files)===$raw, 'Invalid backup manifest.');
    foreach ($files as $name=>$sha) {
        requireOK(is_string($sha) && preg_match('/^[0-9a-f]{64}$/D',$sha), 'Malformed backup checksum.');
        if ($name===DB) continue;
        requireOK(isset(SIDE[$name]), 'Unexpected manifest entry.');
        regular("$saved/$name",SIDE[$name],SERVICE);
        if ($checkSideFiles) digest("$saved/$name",$sha);
    }
    $source="$saved/".DB;
    foreach (['-wal','-shm','-journal'] as $suffix) requireOK(!info($source.$suffix), 'Database has side files.');
    $db=info($source) ? regular($source,LIMIT,SERVICE) : null;
    $z="$root/wirehound.db.zst";
    $packed=info($z) ? regular($z,LIMIT) : null;
    $hash=$instructions=null;
    if ($packed) {
        if (info("$z.sha256")) {
            $hash=rtrim(readSmall("$z.sha256",65),"\n");
            requireOK(preg_match('/^[0-9a-f]{64}$/D',$hash),'Malformed archive checksum.');
        }
        if (info("$root/RESTORE.txt")) $instructions=readSmall("$root/RESTORE.txt",16384);
        requireOK(($hash && $instructions) || ($allowResume && $db), 'Incomplete archive metadata.');
    } else {
        requireOK($db && !info("$z.sha256") && !info("$root/RESTORE.txt"), 'Incomplete backup or interrupted preparation.');
    }
    return ['revision'=>(int)$m[1],'root'=>$root,'source'=>$source,'db'=>$db,'expected'=>$files[DB],
        'manifest'=>$raw,'z'=>$z,'packed'=>$packed,'hash'=>$hash,'instructions'=>$instructions];
}
function syncDir($dir) {
    $f=fopen($dir,'r');
    requireOK($f && fsync($f) && fclose($f), 'Could not sync directory.');
}
function writeFileAtomic($path, $write, $public=false, $verify=null) {
    $dir=dirname($path);
    $tmp=$dir.'/.wirehound-'.bin2hex(random_bytes(16));
    $f=fopen($tmp,'xb');
    requireOK($f,'Could not create temporary file.');
    try {
        $write($f);
        requireOK((!$public || chmod($tmp,0644)) && fsync($f) && fclose($f), 'Could not sync file.');
        if ($verify) $verify($tmp);
        if (info($path)) {
            requireOK($public, 'Refusing to overwrite an existing file.');
            $prior=json_decode(readSmall($path,1024,OWNER,0644),true);
            requireOK(($prior['Version']??0)===1 && array_keys($prior)===
                ['Version','AsOf','Backups','Compressed','Bytes','OriginalBytes'], 'Unexpected inventory file.');
        }
        requireOK(rename($tmp,$path),'Could not publish file.');
        syncDir($dir);
    } finally {
        if (is_resource($f)) fclose($f);
        if (info($tmp)) unlink($tmp);
    }
}
function saveText($path, $text, $public=false) {
    writeFileAtomic($path, function ($f) use ($text) {
        requireOK(fwrite($f,$text)===strlen($text), 'Short metadata write.');
    },$public);
}
function inventory($stages, $publish) {
    requireOK(count($stages)>0 && count($stages)<=64,'Specify one to 64 distinct confirmed stages.');
    $seen=[];
    $bytes=$original=$compressed=0;
    foreach ($stages as $stage) {
        $s=snapshot($stage,false);
        requireOK(!isset($seen[$s['revision']]) && !($s['db'] && $s['packed']), 'Duplicate revision or unfinished preparation.');
        $seen[$s['revision']]=true;
        if ($s['packed']) {
            $compressed++;
            $bytes+=$s['packed']['size'];
            // Older recovery notes may lack the original size. Never infer it.
            if (preg_match('/^Original database bytes ([1-9][0-9]{0,9})$/m',$s['instructions'],$m)
                && (int)$m[1]<=LIMIT && (int)$m[1]>$s['packed']['size']) {
                if ($original!==null) $original+=(int)$m[1];
            } else $original=null;
        } else {
            $bytes+=$s['db']['size'];
            if ($original!==null) $original+=$s['db']['size'];
        }
    }
    $text=json_encode(['Version'=>1,'AsOf'=>time(),'Backups'=>count($seen),'Compressed'=>$compressed,
        'Bytes'=>$bytes,'OriginalBytes'=>$original])."\n";
    if ($publish) {
        $dir=RUN.'/wirehound-upgrade';
        directory($dir,OWNER,0755);
        saveText("$dir/backups.json",$text,true);
    }
    echo $text;
}
// Never run a shell pipeline. Check the decompressor exit status as well as
// comparing its complete output, even if a bad final frame follows valid data.
function streamZstd($args, $limit, $consume) {
    $proc=proc_open(array_merge(['zstd','-q','-c'],$args),[
        ['file','/dev/null','r'],['pipe','w'],['file','/dev/null','w']],$pipes,'/',['PATH'=>getenv('PATH')]);
    requireOK(is_resource($proc),'Cannot run zstd.');
    $total=0;
    try {
        while (!feof($pipes[1])) {
            $buf=fread($pipes[1],65536);
            requireOK($buf!==false && ($buf!=='' || feof($pipes[1])),'Archive read failed.');
            if ($buf==='') break;
            $total+=strlen($buf);
            requireOK($total<=$limit,'Unexpected output size or no space saved.');
            $consume($buf);
        }
    } finally {
        fclose($pipes[1]);
        $rc=proc_close($proc);
    }
    requireOK($rc===0 && $total>0,'Compression or decompression failed.');
    return $total;
}
function compareArchive($path, $s, $size) {
    $f=$s['db'] ? fopen($s['source'],'rb') : null;
    requireOK($f!==false,'Cannot read original.');
    $h=hash_init('sha256');
    $n=streamZstd(['-d','-M32MB','--',$path],$size,function ($buf) use ($h,$f) {
        if ($f) requireOK(fread($f,strlen($buf))===$buf,'Decompressed bytes differ.');
        hash_update($h,$buf);
    });
    if ($f) requireOK(fread($f,1)==='' && feof($f) && fclose($f),'Unexpected original length.');
    requireOK($n===$size && hash_final($h)===$s['expected'],'Archive does not match the pinned database.');
}
function instructions($size,$sha) {
    return "Original database bytes $size\nOriginal database SHA-256 $sha\n".
        "Keep this snapshot private. Check both hashes against trusted recovery records.\n".
        "Check the compressed file with sha256 -q against wirehound.db.zst.sha256.\n".
        "Use umask 077 and copy saved/ to a new private directory on approved storage.\n".
        "Run zstd -d wirehound.db.zst -o NEW_COPY/wirehound.db without overwrite.\n".
        "Require success, exact original size and SHA-256 matching saved/manifest.json.\n".
        "Ensure the service account owns the copy with directory 0700 and files 0600.\n".
        "Run wirehound restore as the service account using the appliance profile, NEW_COPY\n".
        "as source and another unused directory as destination. Compare restored bytes.\n".
        "Retain the separate settings and report archives. Never overwrite live history.\n";
}
function compactSnapshot($mode,$old,$new,$sha,$length) {
    requireOK(preg_match('/^[0-9a-f]{64}$/D',$sha) && preg_match('/^[1-9][0-9]{0,9}$/D',$length)
        && (int)$length<=LIMIT,'Pin the expected original SHA-256 and byte length.');
    $size=(int)$length;
    $canPrepare=$mode==='dry-run' || $mode==='prepare';
    $s=snapshot($old,true,$canPrepare);
    $proof=snapshot($new,true);
    requireOK($s['revision']<$proof['revision'] && $proof['db'] && !$proof['packed'],'Need a newer intact confirmed recovery.');
    digest($proof['source'],$proof['expected']);
    requireOK($s['expected']===$sha && (!$s['db'] || $s['db']['size']===$size),'Original evidence mismatch.');
    if ($s['db']) digest($s['source'],$sha);
    $z=$s['z'];
    $note=instructions($size,$sha);
    if (!$s['packed']) {
        requireOK($canPrepare,'Prepare the compressed copy first.');
        requireOK(disk_free_space($s['root'])>$size+536870912,'Insufficient temporary space and reserve.');
        if ($mode==='dry-run') { echo "Ready to prepare. No files changed.\n"; return; }
        writeFileAtomic($z,function ($f) use ($s,$size) {
            streamZstd(['-3','-T1','--',$s['source']],$size-1,function ($buf) use ($f) {
                requireOK(fwrite($f,$buf)===strlen($buf),'Short archive write.');
            });
        },false,fn($tmp)=>compareArchive($tmp,$s,$size));
        $s['packed']=regular($z,LIMIT);
    } else {
        compareArchive($z,$s,$size);
    }
    // Both a new and an interrupted preparation reach here only after the
    // archive has decoded successfully and matched every original byte.
    requireOK($s['packed']['size']<$size,'Archive did not save space.');
    if ($s['hash']===null || $s['instructions']===null) {
        requireOK($canPrepare && $s['db'],'Cannot repair metadata without the original.');
        $hash=hash_file('sha256',$z);
        requireOK($hash!==false && ($s['hash']===null || $s['hash']===$hash)
            && ($s['instructions']===null || $s['instructions']===$note),'Conflicting archive metadata.');
        requireOK(snapshot($new,true)===$proof && snapshot($old,true,true)===$s,'Snapshot changed during preparation.');
        if ($mode==='dry-run') { echo "Ready to resume preparation. No files changed.\n"; return; }
        if ($s['hash']===null) saveText("$z.sha256","$hash\n");
        if ($s['instructions']===null) saveText($s['root'].'/RESTORE.txt',$note);
        $s['hash']=$hash;
        $s['instructions']=$note;
        requireOK(snapshot($old,true)===$s,'Snapshot changed after preparation.');
    }
    digest($z,$s['hash']);
    requireOK(!$s['db'] || $s['instructions']===$note,'Invalid recovery instructions.');
    if ($mode==='finish' && $s['db']) {
        digest($s['source'],$sha);
        requireOK(snapshot($new,true)===$proof && snapshot($old,true)===$s,'Snapshot changed. Refusing cleanup.');
        requireOK(unlink($s['source']), 'Could not remove redundant database.');
        syncDir(dirname($s['source']));
        $s=snapshot($old,true);
        requireOK(!$s['db'] && $s['packed'],'Recheck the backup.');
    }
    echo json_encode(['State'=>$s['db']?'prepared':'compressed','Bytes'=>$s['packed']['size'],
        'OriginalBytes'=>$size,'SHA256'=>$s['hash']]),"\n";
}
try {
    requireOK(PHP_SAPI==='cli' && PHP_INT_SIZE===8 && PHP_VERSION_ID>=80100 && (int)$argv[1]===OWNER,
        'Run as root with 64-bit PHP 8.1 or later.');
    define('SERVICE',(int)$argv[2]);
    $mode=$argv[3]??'';
    $lock=guardLock();
    if (in_array($mode,['inventory','publish'],true)) {
        inventory(array_slice($argv,4),$mode==='publish');
    } else {
        requireOK($argc===8 && in_array($mode,['dry-run','prepare','finish','verify'],true),
            'Specify mode, older stage, newer stage, SHA-256 and bytes.');
        compactSnapshot($mode,...array_slice($argv,4));
    }
} catch (Throwable $e) {
    file_put_contents('php://stderr',($e instanceof Refusal ? $e->getMessage() : 'Unexpected failure. Inspect the private backup.')."\n");
    exit(1);
}
PHP

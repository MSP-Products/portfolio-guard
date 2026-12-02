<?php
/**
 * Builds the encoded registry files that ship in portfolio-guard/data/ from the plain
 * sources in registry-src/.
 *
 * Usage:
 *   php portfolio-guard/scripts/encode-registry.php           write data/ from registry-src/
 *   php portfolio-guard/scripts/encode-registry.php --check   fail if data/ is out of date
 *
 * registry-src/ is the file you edit, and the one the update feed publishes (the manifest
 * signs its plain bytes). data/ is generated: never edit it by hand. See
 * MSP_PG_RegistryCodec for why the shipped copy is encoded.
 *
 * Exit codes: 0 up to date or written, 1 out of date (--check) or unreadable source.
 */

define('ABSPATH', __DIR__ . '/');
require_once dirname(__DIR__) . '/includes/class-msp-pg-registry-codec.php';

$check     = in_array('--check', $argv, true);
$sourceDir = dirname(dirname(__DIR__)) . '/registry-src';
$targetDir = dirname(__DIR__) . '/data';
$sources   = glob($sourceDir . '/signatures*.json');

if (empty($sources)) {
    fwrite(STDERR, "FAIL: no registry sources found in $sourceDir\n");
    exit(1);
}

$stale = array();
foreach ($sources as $source) {
    $name    = basename($source);
    $encoded = MSP_PG_RegistryCodec::encode(file_get_contents($source));
    if ($encoded === null) {
        fwrite(STDERR, "FAIL: $name is not a registry object.\n");
        exit(1);
    }

    // Compare what the files decode to, not their bytes: the release runner checks files
    // out with CRLF line endings, which would make every committed file look stale.
    $target  = $targetDir . '/' . $name;
    $current = is_file($target) ? MSP_PG_RegistryCodec::decode(file_get_contents($target)) : null;
    if ($current !== null && $current === MSP_PG_RegistryCodec::decode($encoded)) {
        continue;
    }

    $stale[] = $name;
    if (!$check && file_put_contents($target, $encoded) === false) {
        fwrite(STDERR, "FAIL: could not write $target\n");
        exit(1);
    }
}

if ($check && !empty($stale)) {
    fwrite(STDERR, 'FAIL: data/ is out of date for: ' . implode(', ', $stale) . "\n");
    fwrite(STDERR, "Run: php portfolio-guard/scripts/encode-registry.php\n");
    exit(1);
}

echo $check
    ? 'OK: data/ is up to date (' . count($sources) . " files)\n"
    : 'Wrote ' . count($stale) . ' of ' . count($sources) . " files\n";

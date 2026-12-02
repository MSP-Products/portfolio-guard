<?php

require_once __DIR__ . '/bootstrap.php';

/**
 * Covers the at-rest encoding of the signature registries.
 *
 * Why it exists: Wordfence flags a plain registry as malware because it lists the
 * malware's own indicators (issue #10). The registries are therefore stored encoded on
 * disk and decoded on load, and these tests pin both halves: the codec, and the rule
 * that nothing shipped or written by the updater is readable indicator text.
 */
class RegistryCodecTest
{
    private $root;
    private $workspace;

    /** A registry with indicators that must never appear in an encoded file. */
    private $sample = array(
        'schema_version'    => 1,
        'registry_version'  => 99,
        'variants'          => array(
            'codec-sentinel' => array(
                'slug'        => 'codec-sentinel',
                'main_file'   => 'codec-sentinel/codec-sentinel.php',
                'hashes'      => array(),
                'domains'     => array('codec-sentinel-domain.example'),
                'routes'      => array('codec-sentinel/v1'),
                'backdoors'   => array(array('id_param' => 'codec_id', 'token_param' => 'codec_tok', 'token_value' => 'codec-token-value')),
                'ioc_strings' => array('codec-sentinel-ioc'),
            ),
        ),
        'exact_ioc_strings' => array('codec-sentinel-exact'),
    );

    public function run()
    {
        $this->root      = dirname(__DIR__);
        $this->workspace = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'msp-pg-codec-' . uniqid();
        wp_mkdir_p($this->workspace);
        $GLOBALS['msp_pg_test_uploads_base'] = $this->workspace . DIRECTORY_SEPARATOR . 'uploads';
        wp_mkdir_p($GLOBALS['msp_pg_test_uploads_base']);

        // install_verified_registry() records telemetry, which reads both plugin directories.
        if (!defined('WP_PLUGIN_DIR')) {
            define('WP_PLUGIN_DIR', $this->workspace . DIRECTORY_SEPARATOR . 'plugins');
        }
        if (!defined('WPMU_PLUGIN_DIR')) {
            define('WPMU_PLUGIN_DIR', $this->workspace . DIRECTORY_SEPARATOR . 'mu-plugins');
        }

        $this->encoded_round_trips_to_the_same_registry();
        $this->encoded_file_has_no_readable_indicator();
        $this->encoded_file_is_rejected_by_a_registry_without_the_codec();
        $this->plain_registry_still_decodes();
        $this->damaged_files_decode_to_null();
        $this->shipped_data_is_encoded_and_matches_its_source();
        $this->loader_reads_an_encoded_applied_registry();
        $this->loader_re_encodes_a_plain_applied_registry();
        $this->updater_writes_the_applied_registry_encoded();
        $this->every_registry_loader_reads_its_encoded_file();
    }

    private function encoded_round_trips_to_the_same_registry()
    {
        $encoded = MSP_PG_RegistryCodec::encode(json_encode($this->sample));
        $this->assertTrue(is_string($encoded) && $encoded !== '', 'encode returns the file contents');
        $this->assertSame($this->sample, MSP_PG_RegistryCodec::decode($encoded), 'decode(encode(x)) gives back the registry');
    }

    private function encoded_file_has_no_readable_indicator()
    {
        $encoded = MSP_PG_RegistryCodec::encode(json_encode($this->sample));
        foreach ($this->indicators($this->sample) as $indicator) {
            $this->assertFalse(strpos($encoded, $indicator) !== false, $indicator . ' must not be readable in the encoded file');
        }
    }

    private function encoded_file_is_rejected_by_a_registry_without_the_codec()
    {
        // A plugin without the codec (2.3.0 and earlier) rejects a registry with no
        // top-level "variants", and falls back to its own file. Keeping "variants" out of
        // the encoded file is what makes a downgrade safe instead of silently blind.
        $data = json_decode(MSP_PG_RegistryCodec::encode(json_encode($this->sample)), true);
        $this->assertTrue(is_array($data), 'encoded file is JSON');
        $this->assertFalse(isset($data['variants']), 'encoded file has no top-level variants');
        $this->assertFalse(isset($data['exact_ioc_strings']), 'encoded file has no top-level exact_ioc_strings');
    }

    private function plain_registry_still_decodes()
    {
        $this->assertSame($this->sample, MSP_PG_RegistryCodec::decode(json_encode($this->sample)), 'a plain registry decodes unchanged');
    }

    private function damaged_files_decode_to_null()
    {
        $good = json_decode(MSP_PG_RegistryCodec::encode(json_encode($this->sample)), true);

        $cases = array(
            'not json'                  => 'not json at all',
            'json but not an object'    => '"a string"',
            'unknown encoding'          => json_encode(array_merge($good, array('encoding' => 'rot13'))),
            'payload not base64'        => json_encode(array_merge($good, array('payload' => '!!!not base64!!!'))),
            'payload not json'          => json_encode(array_merge($good, array('payload' => base64_encode('not json')))),
            'payload missing'           => json_encode(array_diff_key($good, array('payload' => 1))),
            'version differs from body' => json_encode(array_merge($good, array('registry_version' => 1))),
        );

        foreach ($cases as $label => $raw) {
            $this->assertSame(null, MSP_PG_RegistryCodec::decode($raw), 'decode returns null for: ' . $label);
        }
    }

    private function shipped_data_is_encoded_and_matches_its_source()
    {
        $sourceDir = dirname($this->root) . '/registry-src';
        $files     = glob($this->root . '/data/signatures*.json');
        $this->assertTrue(count($files) === 5, 'five registry files ship in data/');

        foreach ($files as $file) {
            $name   = basename($file);
            $raw    = file_get_contents($file);
            $source = $sourceDir . '/' . $name;

            $this->assertTrue(is_file($source), $name . ' has a readable source in registry-src/');
            $plain = json_decode(file_get_contents($source), true);

            $this->assertSame($plain, MSP_PG_RegistryCodec::decode($raw), $name . ' decodes to its source');
            $this->assertFalse(isset(json_decode($raw, true)['variants']), $name . ' is stored encoded, not plain');
            foreach ($this->indicators($plain) as $indicator) {
                $this->assertFalse(strpos($raw, $indicator) !== false, $name . ' must not contain the readable indicator ' . $indicator);
            }
        }
    }

    private function loader_reads_an_encoded_applied_registry()
    {
        $this->write_applied(MSP_PG_RegistryCodec::encode(json_encode($this->sample)));
        MSP_PG_Signatures::reset();

        $this->assertTrue(isset(MSP_PG_Signatures::family()['variants']['codec-sentinel']), 'an encoded applied registry is used');
        $this->assertSame('applied', MSP_PG_Signatures::registry_metadata()['source'], 'and reported as the applied source');
        $this->remove_applied();
    }

    private function loader_re_encodes_a_plain_applied_registry()
    {
        // Sites that already pulled a registry from the update feed hold a plain copy in uploads.
        $this->write_applied(json_encode($this->sample, JSON_PRETTY_PRINT));
        MSP_PG_Signatures::reset();

        $this->assertTrue(isset(MSP_PG_Signatures::family()['variants']['codec-sentinel']), 'a plain applied registry is still read');
        $onDisk = file_get_contents(MSP_PG_Config::applied_registry_path());
        $this->assertFalse(strpos($onDisk, 'codec-sentinel-ioc') !== false, 'the plain applied copy is rewritten encoded after the first load');
        $this->assertSame($this->sample, MSP_PG_RegistryCodec::decode($onDisk), 'and still holds the same registry');
        $this->remove_applied();
    }

    private function updater_writes_the_applied_registry_encoded()
    {
        $plainFeed = json_encode($this->sample, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        $this->assertTrue(MSP_PG_Updater::install_verified_registry($plainFeed, 99), 'install succeeds');

        $onDisk = file_get_contents(MSP_PG_Config::applied_registry_path());
        $this->assertFalse(strpos($onDisk, 'codec-sentinel-ioc') !== false, 'the updater never leaves a readable indicator in uploads');
        $this->assertSame($this->sample, MSP_PG_RegistryCodec::decode($onDisk), 'the written copy decodes to the feed registry');
        $this->remove_applied();
    }

    private function every_registry_loader_reads_its_encoded_file()
    {
        // The four additive registries read data/ directly. Their encoded files carry
        // schema_version 1, so a loader that forgot to decode would still report itself
        // available while holding an empty registry and silently stop matching that
        // family. Compare what each loader holds with its plain source instead.
        $loaders = array(
            'MSP_PG_SC_Signatures'             => 'signatures-sc-macrocue.json',
            'MSP_PG_WLH_Signatures'            => 'signatures-wp-link-helper.json',
            'MSP_PG_ClonedDoorway_Signatures'  => 'signatures-cloned-doorway.json',
            'MSP_PG_DoorwayGen_Signatures'     => 'signatures-doorway-content-gen.json',
        );

        foreach ($loaders as $class => $file) {
            $class::reset();
            $this->assertTrue($class::registry_available(), $class . ' registry loads');

            $held = new ReflectionProperty($class, 'registry');
            $held->setAccessible(true);
            $source = json_decode(file_get_contents(dirname($this->root) . '/registry-src/' . $file), true);
            $this->assertSame($source, $held->getValue(), $class . ' holds the decoded registry, not the encoded envelope');
        }

        MSP_PG_Signatures::reset();
        $this->assertTrue(MSP_PG_Signatures::registry_available(), 'main registry loads');
        $this->assertSame('installed', MSP_PG_Signatures::registry_metadata()['source'], 'from the shipped file');
        $this->assertTrue(isset(MSP_PG_Signatures::family()['variants']['laravel-janet']), 'with its variants decoded');
    }

    // -------------------------------------------------------------------------

    private function indicators(array $registry)
    {
        $found = array();
        array_walk_recursive($registry, function ($value, $key) use (&$found) {
            $skip = array('schema_version', 'registry_version', 'hashes');
            if (is_string($value) && strlen($value) >= 8 && !in_array($key, $skip, true) && !ctype_xdigit($value)) {
                $found[] = $value;
            }
        });
        return array_values(array_unique($found));
    }

    private function write_applied($contents)
    {
        $path = MSP_PG_Config::applied_registry_path();
        wp_mkdir_p(dirname($path));
        file_put_contents($path, $contents);
    }

    private function remove_applied()
    {
        $path = MSP_PG_Config::applied_registry_path();
        if (file_exists($path)) {
            unlink($path);
        }
        MSP_PG_Signatures::reset();
    }

    private function assertTrue($condition, $message)
    {
        if (!$condition) {
            throw new RuntimeException($message);
        }
    }

    private function assertFalse($condition, $message)
    {
        $this->assertTrue(!$condition, $message);
    }

    private function assertSame($expected, $actual, $message)
    {
        if ($expected !== $actual) {
            throw new RuntimeException($message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')');
        }
    }
}

$test = new RegistryCodecTest();
$test->run();
echo "RegistryCodecTest passed\n";

<?php

require_once __DIR__ . '/bootstrap.php';

/**
 * Regression test for the two signatures from issue #12: the fake "WP Core Utilities"
 * plugin, and a counterfeit of WP Mail Debugger, which is a real wordpress.org plugin
 * with the same folder, main file and version number.
 *
 * The positive side (both stubs are confirmed malware) lives in the validation gate's
 * known-malware corpus. This file covers what must NOT happen: the real plugin being
 * flagged, and anything being deleted on its folder name alone.
 */
class CounterfeitPluginSignaturesTest
{
    private $workspace;
    private $pluginRoot;

    public function run()
    {
        $this->workspace  = sys_get_temp_dir() . DIRECTORY_SEPARATOR . 'msp-pg-cps-' . uniqid();
        $this->pluginRoot = $this->workspace . DIRECTORY_SEPARATOR . 'plugins';
        wp_mkdir_p($this->pluginRoot);

        if (!defined('WP_PLUGIN_DIR')) {
            define('WP_PLUGIN_DIR', $this->pluginRoot);
        }
        if (!defined('WPMU_PLUGIN_DIR')) {
            define('WPMU_PLUGIN_DIR', $this->workspace . DIRECTORY_SEPARATOR . 'mu-plugins');
        }
        $GLOBALS['msp_pg_test_uploads_base'] = $this->workspace . DIRECTORY_SEPARATOR . 'uploads';
        wp_mkdir_p($GLOBALS['msp_pg_test_uploads_base']);

        try {
            $this->assertRegistryAdvanced();
            $this->assertCoreUtilitiesEntry();
            $this->assertCounterfeitEntryNamesNothingTheRealPluginHas();
            $this->assertRealMailDebuggerIsLeftAlone();
            $this->assertCounterfeitIsDeactivatedButKept();
            $this->assertCoreUtilitiesFolderNameAloneNeverDeletes();
            $this->assertCoreUtilitiesFolderPlusCodeStringIsRemoved();
        } finally {
            $this->cleanup($this->workspace);
        }
    }

    private function assertRegistryAdvanced()
    {
        $meta = MSP_PG_Signatures::registry_metadata();
        $this->assertTrue($meta !== null && $meta['version'] >= 4, 'Registry version must be 4 or higher so sites accept the new entries');
    }

    private function assertCoreUtilitiesEntry()
    {
        $entry = MSP_PG_Signatures::variant_by_slug('wp-core-util');
        $this->assertTrue($entry !== null, 'wp-core-util must be registered');
        // Folder and main file together count as two matches, which deletes. The incident report asks
        // for the name to be correlated with hashes or source first.
        $this->assertSame('', $entry['main_file'], 'wp-core-util must not name a primary file');
        $this->assertSame(14, count($entry['hashes']), 'wp-core-util registers 14 of the 15 reported files; uninstall.php is left out');
        $this->assertHashFormat($entry['hashes']);
        $this->assertFalse(in_array('wpu/v1', $entry['routes'], true), 'wpu/v1 is too short to be a safe match');
    }

    private function assertCounterfeitEntryNamesNothingTheRealPluginHas()
    {
        $this->assertTrue(MSP_PG_Signatures::variant_by_slug('wp-mail-debugger') === null, 'The folder name wp-mail-debugger belongs to a real plugin and must never be registered');
        $this->assertFalse(array_key_exists('wp-mail-debugger.php', MSP_PG_Signatures::known_primary_plugin_files()), 'The main file name belongs to a real plugin and must never be registered');

        $entry = MSP_PG_Signatures::variant_by_slug('hsp-counterfeit-mail-debugger');
        $this->assertTrue($entry !== null, 'The counterfeit must be registered under its own name');
        // The report also lists ten JavaScript files renamed to .mp3. Their contents were not examined, and a
        // hash match deletes the whole plugin that holds the file, so a renamed copy of a common library
        // would take legitimate plugins with it. Only the counterfeit's own PHP file is listed.
        $this->assertSame(1, count($entry['hashes']), 'Only the counterfeit PHP file hash may be registered');
        $this->assertHashFormat($entry['hashes']);
    }

    private function assertRealMailDebuggerIsLeftAlone()
    {
        $dir = $this->install('wp-mail-debugger', 'wp-mail-debugger.php', "<?php\n/**\n * Plugin Name: WP Mail Debugger\n * Version: 1.1\n */\nnamespace TimothyBJacobs\\WPMailDebugger;\n");

        $this->assertTrue(MSP_PG_Detector::detect($dir) === null, 'The real WP Mail Debugger must not be detected');

        $report = $this->scan('wp-mail-debugger/wp-mail-debugger.php');
        $this->assertSame(array(), $report['detections'], 'A scan must report nothing for the real WP Mail Debugger');
        $this->assertSame(array(), $GLOBALS['msp_pg_test_deactivated_plugins'], 'The real WP Mail Debugger must stay active');
        $this->assertTrue(is_dir($dir), 'The real WP Mail Debugger must stay on disk');
        $this->cleanup($dir);
    }

    /** A changed copy of the counterfeit has no known hash, so its code strings only deactivate it. */
    private function assertCounterfeitIsDeactivatedButKept()
    {
        $dir = $this->install('wp-mail-debugger', 'wp-mail-debugger.php', "<?php\n/**\n * Plugin Name: WP Mail Debugger\n * Version: 1.1\n */\n// hsp_ajax_disable_scanners\n");

        $detection = $this->onlyDetection($this->scan('wp-mail-debugger/wp-mail-debugger.php'));
        $this->assertSame('tier1', $detection['tier'], 'One counterfeit code string is enough to confirm it');
        $this->assertTrue(in_array('PLUGIN_DEACTIVATED', $detection['actions'], true), 'The counterfeit must be deactivated');
        $this->assertTrue(is_dir($dir), 'Without a known hash the counterfeit stays on disk for an operator');
        $this->cleanup($dir);
    }

    private function assertCoreUtilitiesFolderNameAloneNeverDeletes()
    {
        $dir = $this->install('wp-core-util', 'wp-core-util.php', "<?php\n/**\n * Plugin Name: In-house Utilities\n */\nfunction in_house_utilities() { return true; }\n");

        $detection = $this->onlyDetection($this->scan('wp-core-util/wp-core-util.php'));
        $this->assertFalse(in_array('LIVE_PLUGIN_REMOVED', $detection['actions'], true), 'The folder name alone must not remove a plugin');
        $this->assertTrue(is_dir($dir), 'A plugin that only shares the folder name must stay on disk');
        $this->cleanup($dir);
    }

    private function assertCoreUtilitiesFolderPlusCodeStringIsRemoved()
    {
        $dir = $this->install('wp-core-util', 'wp-core-util.php', "<?php\n/**\n * Plugin Name: WP Core Utilities\n */\n// WPU_DEFAULT_API_KEY\n");

        $detection = $this->onlyDetection($this->scan('wp-core-util/wp-core-util.php'));
        $this->assertTrue(in_array('LIVE_PLUGIN_REMOVED', $detection['actions'], true), 'The folder name plus a code string must remove the plugin');
        $this->assertFalse(is_dir($dir), 'The confirmed fake must be gone from the plugins folder');
        $this->cleanup($dir);
    }

    private function install($folder, $file, $contents)
    {
        $dir = $this->pluginRoot . DIRECTORY_SEPARATOR . $folder;
        wp_mkdir_p($dir);
        file_put_contents($dir . DIRECTORY_SEPARATOR . $file, $contents);
        return $dir;
    }

    private function scan($activePlugin)
    {
        $GLOBALS['msp_pg_test_options']             = array('active_plugins' => array($activePlugin));
        $GLOBALS['msp_pg_test_transients']          = array();
        $GLOBALS['msp_pg_test_deactivated_plugins'] = array();
        return MSP_PG_Remediator::run_scan('counterfeit-plugin-signatures-test');
    }

    private function onlyDetection($report)
    {
        $this->assertSame(1, count($report['detections']), 'Exactly one detection expected');
        return $report['detections'][0];
    }

    private function assertHashFormat($hashes)
    {
        $this->assertSame(count($hashes), count(array_unique($hashes)), 'Hashes must not repeat');
        foreach ($hashes as $hash) {
            $this->assertTrue((bool) preg_match('/^[0-9A-F]{64}$/', $hash), 'Hash must be 64 uppercase hex characters: ' . $hash);
        }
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
            throw new RuntimeException($message . ' Expected `' . var_export($expected, true) . '` but got `' . var_export($actual, true) . '`.');
        }
    }

    private function cleanup($dir)
    {
        if (!is_dir($dir)) {
            return;
        }
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterator as $item) {
            $item->isDir() ? @rmdir($item->getPathname()) : @unlink($item->getPathname());
        }
        @rmdir($dir);
    }
}

$test = new CounterfeitPluginSignaturesTest();
$test->run();
echo "CounterfeitPluginSignaturesTest passed\n";

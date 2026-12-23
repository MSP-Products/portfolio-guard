<?php

if (!defined('ABSPATH')) {
    exit;
}

/**
 * Stores signature registries encoded on disk and decodes them on load.
 *
 * Why: a registry lists the malware's own indicators (backdoor parameters, tokens,
 * domains, dropper filenames). Left readable, Wordfence reads the file as malware and
 * raises a critical alert on every site that runs it. The encoded file carries the whole
 * registry as one base64 payload and nothing else.
 *
 * The envelope has no top-level "variants" or "exact_ioc_strings" on purpose. A plugin
 * without this codec (2.3.0 and earlier) rejects a registry without them and falls back
 * to its own file, so an encoded copy left in uploads after a downgrade is ignored
 * instead of being read as indicators that no longer match anything.
 *
 * The update feed stays plain: the manifest signs the plain bytes, and a site encodes
 * the registry only when it writes it to disk.
 */
class MSP_PG_RegistryCodec
{
    const ENCODING = 'base64';

    /**
     * Encode a plain registry JSON string into the file contents stored on disk.
     * Returns null when the input is not a registry object.
     */
    public static function encode($plainJson)
    {
        $registry = json_decode((string) $plainJson, true);
        if (!is_array($registry)) {
            return null;
        }

        $payload = json_encode($registry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        if ($payload === false) {
            return null;
        }

        $envelope = array(
            'schema_version'   => 1,
            'encoding'         => self::ENCODING,
            'registry_version' => isset($registry['registry_version']) ? $registry['registry_version'] : 0,
            'payload'          => base64_encode($payload),
        );

        return json_encode($envelope, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n";
    }

    /**
     * Decode file contents, plain or encoded, into the registry array.
     * Returns null for anything that is not a readable registry.
     */
    public static function decode($raw)
    {
        $data = @json_decode((string) $raw, true);
        if (!is_array($data)) {
            return null;
        }

        if (!array_key_exists('encoding', $data)) {
            return $data;
        }

        return self::decode_envelope($data);
    }

    /**
     * True when the contents are an encoded registry rather than a plain one.
     */
    public static function is_encoded($raw)
    {
        $data = @json_decode((string) $raw, true);
        return is_array($data) && array_key_exists('encoding', $data);
    }

    /**
     * Rewrite a plain registry file as an encoded one. A file that is already encoded,
     * missing, or not a registry is left alone. Best effort: a write failure leaves the
     * plain copy in place, and the next load tries again.
     */
    public static function encode_file_in_place($path)
    {
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return false;
        }

        $raw = @file_get_contents($path);
        if ($raw === false || self::is_encoded($raw)) {
            return false;
        }

        $encoded = self::encode($raw);
        if ($encoded === null) {
            return false;
        }

        // Not `.tmp`: the updater writes that name for the same file, and two writers sharing
        // one temp file can rename a half-written copy into place.
        $tmp = $path . '.' . uniqid('', true) . '.tmp';
        if (@file_put_contents($tmp, $encoded) === false) {
            @unlink($tmp);
            return false;
        }

        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }

        return true;
    }

    private static function decode_envelope(array $envelope)
    {
        if ($envelope['encoding'] !== self::ENCODING || !isset($envelope['payload']) || !is_string($envelope['payload'])) {
            return null;
        }

        $json = base64_decode($envelope['payload'], true);
        if ($json === false) {
            return null;
        }

        $registry = @json_decode($json, true);
        if (!is_array($registry)) {
            return null;
        }

        // The version in the envelope is what a quick look at the file shows; if it
        // disagrees with the registry inside, the file was edited by hand.
        $inner = isset($registry['registry_version']) ? $registry['registry_version'] : 0;
        $outer = isset($envelope['registry_version']) ? $envelope['registry_version'] : 0;
        return $inner === $outer ? $registry : null;
    }
}

<?php

/**
 * Exercise the optional parts of the compiled-in modules, the ones an application
 * relies on but `php -m` cannot show, and fail naming each one that does not work.
 *
 * Runs on the static binary alone (`php -n`), with no network, font, or file outside
 * the temporary folder, so it works in the build and in every smoke-test container.
 * A module this build does not have is not checked: the module gate decides whether a
 * branch may leave it out, and a discovery build leaves out what does not compile.
 * mbregex is no module of its own, so a branch without it names it as an argument.
 *
 * Usage: php -n verify-features.php [left-out extension...]
 */

error_reporting(E_ALL & ~E_DEPRECATED);
set_error_handler(static function (int $level, string $message): bool {
    if (error_reporting() & $level) {
        throw new RuntimeException($message);
    }

    return false;
});

$failures = [];
$passed = 0;
$check = static function (string $module, string $feature, callable $works) use (&$failures, &$passed): void {
    if (!extension_loaded($module)) {
        return;
    }
    try {
        $result = $works();
    } catch (Throwable $error) {
        $result = $error->getMessage();
    }
    if ($result === true) {
        $passed++;
    } else {
        $failures[] = "$module: $feature" . (is_string($result) ? ": $result" : '');
    }
};

$check('mbstring', 'regular expressions', static fn () => in_array('mbregex', $argv, true) || mb_split('\s+', 'één twee') === ['één', 'twee']
    && mb_ereg_replace('[é]', 'e', 'één') === 'een');
$check('standard', 'bcrypt passwords', static fn () => password_verify('x', password_hash('x', PASSWORD_BCRYPT)));
// OpenSSL provides Argon2 from PHP 8.4 on, and sodium on every branch.
$argon2 = extension_loaded('sodium') || (PHP_VERSION_ID >= 80400 && extension_loaded('openssl'));
$check('standard', 'Argon2id passwords', static fn () => !$argon2 || password_verify('x', password_hash('x', PASSWORD_ARGON2ID)));

foreach (['gif', 'png', 'jpeg', 'webp', 'avif', 'bmp'] as $format) {
    $check('gd', $format, static function () use ($format): bool {
        $image = imagecreatetruecolor(32, 16);
        ob_start();
        try {
            ('image' . $format)($image);
        } finally {
            $bytes = ob_get_clean();
        }

        return imagesx(imagecreatefromstring($bytes)) === 32;
    });
}
$check('gd', 'FreeType text', static fn () => gd_info()['FreeType Support'] && function_exists('imagettftext'));

foreach (['SSL', 'LIBZ', 'BROTLI', 'ZSTD', 'HTTP2', 'IPV6', 'UNIX_SOCKETS'] as $feature) {
    $check('curl', $feature, static fn () => (curl_version()['features'] & constant("CURL_VERSION_$feature")) !== 0);
}

$check('curl', 'SFTP and SCP', static fn () => array_diff(['sftp', 'scp'], curl_version()['protocols']) === []);

foreach (['DEFLATE', 'BZIP2', 'XZ', 'LZMA', 'ZSTD'] as $method) {
    $check('zip', $method, static function () use ($method): bool {
        $file = tempnam(sys_get_temp_dir(), 'zip');
        $zip = new ZipArchive();
        try {
            $data = str_repeat('compressible ', 500);
            $zip->open($file, ZipArchive::OVERWRITE);
            $zip->addFromString('entry', $data);
            if (!$zip->setCompressionName('entry', constant("ZipArchive::CM_$method")) || !$zip->close()) {
                return false;
            }
            $zip->open($file);

            return $zip->getFromName('entry') === $data;
        } finally {
            // An archive still open would write its file again when it is freed.
            unset($zip);
            unlink($file);
        }
    });
}
$check('zip', 'AES-256 encryption', static fn () => ZipArchive::isEncryptionMethodSupported(ZipArchive::EM_AES_256));

$check('openssl', 'AES-256-GCM', static function (): bool {
    $sealed = openssl_encrypt('x', 'aes-256-gcm', str_repeat('k', 32), OPENSSL_RAW_DATA, str_repeat('n', 12), $tag);

    return openssl_decrypt($sealed, 'aes-256-gcm', str_repeat('k', 32), OPENSSL_RAW_DATA, str_repeat('n', 12), $tag) === 'x';
});
$check('openssl', 'TLS 1.2 and 1.3 streams', static fn () => array_diff(['tlsv1.2', 'tlsv1.3'], stream_get_transports()) === []);
$check('zlib', 'phar compression', static fn () => !extension_loaded('phar') || Phar::canCompress(Phar::GZ));
$check('openssl', 'phar signatures', static fn () => !extension_loaded('phar')
    || in_array('OpenSSL', Phar::getSupportedSignatures(), true));
$check('bz2', 'phar compression', static fn () => !extension_loaded('phar') || Phar::canCompress(Phar::BZ2));

$check('sqlite3', 'FTS5, R*Tree, JSON, and math', static function (): bool {
    $database = new SQLite3(':memory:');
    $database->enableExceptions(true);
    $database->exec('CREATE VIRTUAL TABLE words USING fts5(word)');
    $database->exec('CREATE VIRTUAL TABLE boxes USING rtree(id, low, high)');

    return $database->querySingle("SELECT json_extract('{\"a\": 2}', '$.a') + sqrt(4)") === 4.0;
});
$mysqlnd = static function (string $line): bool {
    ob_start();
    phpinfo(INFO_MODULES);

    return str_contains(ob_get_clean(), $line);
};
$check('mysqlnd', 'TLS', static fn () => $mysqlnd('core SSL => supported'));
$check('openssl', 'mysqlnd caching_sha2_password', static fn () => !extension_loaded('mysqlnd')
    || $mysqlnd('auth_plugin_caching_sha2_password'));

$check('intl', 'full locale data', static fn () => count(ResourceBundle::getLocales('')) > 700
    && (new NumberFormatter('de_DE', NumberFormatter::DECIMAL))->format(1234.5) === '1.234,5'
    && transliterator_transliterate('Any-Latin; Latin-ASCII', 'Ж') === 'Z'
    && idn_to_ascii('münchen.de') === 'xn--mnchen-3ya.de');
$check('iconv', 'Shift JIS and transliteration', static fn () => iconv('UTF-8', 'SHIFT_JIS', '漢') === "\x8a\xbf"
    && iconv('UTF-8', 'ASCII//TRANSLIT', 'é') !== false);
$check('xsl', 'EXSLT', static fn () => (new XSLTProcessor())->hasExsltSupport());
$check('pcre', 'JIT and Unicode', static fn () => ini_get('pcre.jit') === '1' && preg_match('/^\p{Lu}$/u', 'É') === 1);

if ($failures !== []) {
    fwrite(STDERR, "Features this build lacks:\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, "  - $failure\n");
    }
    exit(1);
}
echo "Feature check passed: $passed features.\n";

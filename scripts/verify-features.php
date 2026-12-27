<?php

/**
 * Exercise the optional parts of the compiled-in modules, the ones an application
 * relies on but `php -m` cannot show, and fail naming each one that does not work.
 *
 * Runs on the static binary alone (`php -n`), with no network, font, or file outside
 * the temporary folder, so it works in the build and in every smoke-test container.
 *
 * Usage: php -n verify-features.php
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
$check = static function (string $feature, callable $works) use (&$failures, &$passed): void {
    try {
        $result = $works();
    } catch (Throwable $error) {
        $result = $error->getMessage();
    }
    if ($result === true) {
        $passed++;
    } else {
        $failures[] = $feature . (is_string($result) ? ": $result" : '');
    }
};

$check('mbstring regular expressions', static fn () => mb_split('\s+', 'één twee') === ['één', 'twee']
    && mb_ereg_replace('[é]', 'e', 'één') === 'een');
$check('hash: mhash functions', static fn () => bin2hex(mhash(MHASH_MD5, 'x')) === md5('x'));
$check('password: bcrypt', static fn () => password_verify('x', password_hash('x', PASSWORD_BCRYPT)));
$check('password: Argon2id', static fn () => password_verify('x', password_hash('x', PASSWORD_ARGON2ID)));

foreach (['gif', 'png', 'jpeg', 'webp', 'avif', 'bmp'] as $format) {
    $check("gd: $format", static function () use ($format): bool {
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
$check('gd: FreeType text', static fn () => gd_info()['FreeType Support'] && function_exists('imagettftext'));

foreach (['SSL', 'LIBZ', 'BROTLI', 'ZSTD', 'HTTP2', 'IPV6', 'UNIX_SOCKETS'] as $feature) {
    $check("curl: $feature", static fn () => (curl_version()['features'] & constant("CURL_VERSION_$feature")) !== 0);
}

foreach (['DEFLATE', 'BZIP2', 'XZ', 'LZMA', 'ZSTD'] as $method) {
    $check("zip: $method", static function () use ($method): bool {
        $file = tempnam(sys_get_temp_dir(), 'zip');
        try {
            $data = str_repeat('compressible ', 500);
            $zip = new ZipArchive();
            $zip->open($file, ZipArchive::OVERWRITE);
            $zip->addFromString('entry', $data);
            if (!$zip->setCompressionName('entry', constant("ZipArchive::CM_$method")) || !$zip->close()) {
                return false;
            }
            $zip->open($file);

            return $zip->getFromName('entry') === $data;
        } finally {
            unlink($file);
        }
    });
}
$check('zip: AES-256 encryption', static fn () => ZipArchive::isEncryptionMethodSupported(ZipArchive::EM_AES_256));

$check('openssl: AES-256-GCM', static function (): bool {
    $sealed = openssl_encrypt('x', 'aes-256-gcm', str_repeat('k', 32), OPENSSL_RAW_DATA, str_repeat('n', 12), $tag);

    return openssl_decrypt($sealed, 'aes-256-gcm', str_repeat('k', 32), OPENSSL_RAW_DATA, str_repeat('n', 12), $tag) === 'x';
});
$check('streams: TLS 1.2 and 1.3', static fn () => array_diff(['tlsv1.2', 'tlsv1.3'], stream_get_transports()) === []);
$check('phar: gzip, bzip2, and OpenSSL signatures', static fn () => Phar::canCompress(Phar::GZ)
    && Phar::canCompress(Phar::BZ2) && in_array('OpenSSL', Phar::getSupportedSignatures(), true));

$check('pdo: MySQL, PostgreSQL, and SQLite', static fn () => array_diff(['mysql', 'pgsql', 'sqlite'], PDO::getAvailableDrivers()) === []);
$check('sqlite: FTS5, R*Tree, JSON, and math', static function (): bool {
    $database = new SQLite3(':memory:');
    $database->enableExceptions(true);
    $database->exec('CREATE VIRTUAL TABLE words USING fts5(word)');
    $database->exec('CREATE VIRTUAL TABLE boxes USING rtree(id, low, high)');

    return $database->querySingle("SELECT json_extract('{\"a\": 2}', '$.a') + sqrt(4)") === 4.0;
});
$check('mysqlnd: TLS and caching_sha2_password', static function (): bool {
    ob_start();
    phpinfo(INFO_MODULES);
    $modules = ob_get_clean();

    return str_contains($modules, 'core SSL => supported')
        && str_contains($modules, 'auth_plugin_caching_sha2_password');
});

$check('intl: full locale data', static fn () => count(ResourceBundle::getLocales('')) > 700
    && (new NumberFormatter('de_DE', NumberFormatter::DECIMAL))->format(1234.5) === '1.234,5'
    && transliterator_transliterate('Any-Latin; Latin-ASCII', 'Ж') === 'Z'
    && idn_to_ascii('münchen.de') === 'xn--mnchen-3ya.de');
$check('iconv: Shift JIS and transliteration', static fn () => iconv('UTF-8', 'SHIFT_JIS', '漢') === "\x8a\xbf"
    && iconv('UTF-8', 'ASCII//TRANSLIT', 'é') !== false);
$check('xsl: EXSLT', static fn () => (new XSLTProcessor())->hasExsltSupport());
$check('pcre: JIT and Unicode', static fn () => ini_get('pcre.jit') === '1' && preg_match('/^\p{Lu}$/u', 'É') === 1);

if ($failures !== []) {
    fwrite(STDERR, "Features this build lacks:\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, "  - $failure\n");
    }
    exit(1);
}
echo "Feature check passed: $passed features.\n";

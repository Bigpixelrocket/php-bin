<?php

/**
 * Fail when a loaded module lacks a function or method its own PHP source declares.
 *
 * `php -m` names a module whatever was compiled into it, so mbstring without its
 * regular expressions, or gd without JPEG, passes the module gate. php-src declares
 * every function a module can have in its stub files, the conditional ones included,
 * so the difference between those files and the running binary is what the build left
 * out. Everything left out on purpose is in ABSENT, with the reason.
 *
 * Usage: php -n verify-functions.php <php-src folder> [left-out extension...]
 */

// Names are lowercase; `*` matches any run of characters.
const ABSENT = [
    'config_get_hash' => 'debug builds only',
    'zend_thread_id' => 'debug builds only',
    'dom\\htmldocument::debuggettemplatecount' => 'debug builds only',
    'imagegrabscreen' => 'Windows only',
    'imagegrabwindow' => 'Windows only',
    'sapi_windows_*' => 'Windows only',
    'socket_wsaprotocol_info_*' => 'Windows only',
    'pcntl_forkx' => 'Solaris only',
    'pcntl_rfork' => 'FreeBSD only',
    'pcntl_setns' => 'needs pidfd_open() from glibc 2.36, and the Linux builds run from 2.17 on',
    'imagecreatefromxpm' => 'needs libXpm and X11, for a format no browser shows',
    'ldap_8859_to_t61' => 'OpenLDAP does not provide it',
    'ldap_t61_to_8859' => 'OpenLDAP does not provide it',
    'ldap_connect_wallet' => 'Oracle LDAP only',
    'ldap_sasl_bind' => 'needs Cyrus SASL, whose mechanisms are plugins a static build cannot load',
];

// Functions only some supported platforms have.
const ABSENT_ON = [
    'Darwin' => [
        'pcntl_getcpu',
        'pcntl_getcpuaffinity',
        'pcntl_setcpuaffinity',
        'pcntl_sigtimedwait',
        'pcntl_sigwaitinfo',
        'pcntl_unshare',
        'posix_eaccess',
    ],
    'Linux' => [
        'pcntl_getqos_class',
        'pcntl_setqos_class',
    ],
];

// PHP 8.2 and 8.3 enable hardware AES-GCM on x86_64 only.
const ABSENT_ON_ARM_BEFORE_84 = ['sodium_crypto_aead_aes256gcm_*'];

// Functions an extension of the build recipe adds to another module, absent when a
// branch leaves that extension out. An extension's own functions need no entry: a
// module that is not loaded is not checked.
const ADDED_BY = [
    'mbregex' => ['mb_ereg*', 'mb_regex_*', 'mb_split'],
    'openssl' => ['ftp_ssl_connect'],
];

/**
 * @return list<string> functions as `name` and methods as `Class::name`, both with
 *                      their namespace
 */
function declared_callables(string $stub): array
{
    $tokens = array_values(array_filter(
        PhpToken::tokenize(file_get_contents($stub)),
        static fn (PhpToken $token): bool => !$token->isIgnorable(),
    ));
    $callables = [];
    $namespace = '';
    $class = null;
    $depth = 0;
    $classDepth = 0;
    foreach ($tokens as $index => $token) {
        $next = $tokens[$index + 1] ?? null;
        if ($token->text === '{') {
            $depth++;
        } elseif ($token->text === '}') {
            $depth--;
            if ($class !== null && $depth === $classDepth) {
                $class = null;
            }
        } elseif ($token->is(T_NAMESPACE)) {
            $namespace = $next->is([T_STRING, T_NAME_QUALIFIED]) ? $next->text . '\\' : '';
        } elseif ($class === null && $token->is([T_CLASS, T_INTERFACE, T_TRAIT, T_ENUM]) && $next->is(T_STRING)) {
            $class = $namespace . $next->text;
            $classDepth = $depth;
        } elseif ($token->is(T_FUNCTION)) {
            // A name can be a keyword (clone, exit) and can follow a by-reference sign.
            // Without an opening parenthesis this is a constant called FUNCTION.
            $offset = $next->text === '&' ? 2 : 1;
            // PDO drivers declare the methods they add to PDO on a `..._Ext` class that
            // exists only in the stub.
            if ($tokens[$index + $offset + 1]->text === '(' && !str_ends_with($class ?? '', '_Ext')) {
                $callables[] = ($class === null ? $namespace : $class . '::') . $tokens[$index + $offset]->text;
            }
        }
    }

    return $callables;
}

/** @param list<string> $leftOut */
function is_absent_on_purpose(string $name, array $leftOut): bool
{
    $patterns = [
        ...array_keys(ABSENT),
        ...(ABSENT_ON[PHP_OS_FAMILY] ?? []),
        ...(PHP_VERSION_ID < 80400 && in_array(php_uname('m'), ['arm64', 'aarch64'], true) ? ABSENT_ON_ARM_BEFORE_84 : []),
        ...array_merge(...array_values(array_intersect_key(ADDED_BY, array_flip($leftOut)))),
    ];
    foreach ($patterns as $pattern) {
        if (fnmatch($pattern, strtolower($name), FNM_NOESCAPE)) {
            return true;
        }
    }

    return false;
}

$source = $argv[1] ?? '';
$leftOut = array_slice($argv, 2);
if (!is_dir("$source/ext/standard")) {
    fwrite(STDERR, "Usage: php -n verify-functions.php <php-src folder> [left-out extension...]\n");
    exit(2);
}

// The module gate decides whether a branch may leave the tokenizer out.
if (!extension_loaded('tokenizer')) {
    echo "Function check skipped: this build has no tokenizer to read the stubs with.\n";
    exit(0);
}

// Two modules are not named like their source folder.
$folders = array_map(
    static fn (string $module): string => match (strtolower($module)) {
        'core' => 'Zend',
        'zend opcache' => 'ext/opcache',
        default => 'ext/' . strtolower($module),
    },
    get_loaded_extensions(),
);

$checked = 0;
$missing = [];
foreach ($folders as $folder) {
    foreach (glob("$source/$folder/{,*/}*.stub.php", GLOB_BRACE) as $stub) {
        foreach (declared_callables($stub) as $callable) {
            $checked++;
            $exists = str_contains($callable, '::')
                ? method_exists(...explode('::', $callable))
                : function_exists($callable);
            if (!$exists && !is_absent_on_purpose($callable, $leftOut)) {
                $missing[] = basename($folder) . ": $callable()";
            }
        }
    }
}

// A moved or renamed stub layout must not pass as a build with nothing missing.
if ($checked < 1500) {
    fwrite(STDERR, "Only $checked functions found in the stubs of $source; the check no longer reads them.\n");
    exit(1);
}
if ($missing !== []) {
    fwrite(STDERR, "Functions the PHP source declares but this build lacks:\n");
    foreach (array_unique($missing) as $line) {
        fwrite(STDERR, "  - $line\n");
    }
    exit(1);
}
echo "Function check passed: $checked functions and methods.\n";

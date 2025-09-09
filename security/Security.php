<?php
/**
 * security.php — Utility keamanan serbaguna untuk aplikasi PHP.
 * Fitur:
 * - Session & header hardening (HSTS, CSP builder, XFO, etc)
 * - CSRF token (per-form) + method guard POST
 * - Input validation & output escaping kontekstual (HTML/Attr/URL/JS/CSS)
 * - Password hashing (Argon2i/Argon2id/BCrypt) + rehash check
 * - PDO helper (prepared-only), transaksi, pagination
 * - Upload aman (MIME real, size cap, random name, outside webroot)
 * - Rate limiting (APCu/file)
 * - Origin/Referrer guard, safe redirect (host whitelist)
 * - JWT (HS256/HS512) tanpa dependensi eksternal
 * - Enkripsi simetris (libsodium; fallback OpenSSL AES-256-GCM)
 * - HMAC signing/verify, timing-safe compare
 * - Utility random, IP, user agent fingerprint ringan
 *
 * Catatan:
 * - Sesuaikan CSP origins & domain whitelist dengan environment Anda.
 * - Jangan kirim error detail ke user di production; log saja.
 */

declare(strict_types=1);

final class Security
{
    /* ============================================================
     * 0) Konfigurasi (silakan override lewat setter atau .env)
     * ============================================================ */
    private static array $cfg = [
        'https_only'       => null, // null = auto via $_SERVER['HTTPS']
        'hsts'             => true,
        'csp'              => [ // default CSP sangat ketat; sesuaikan
            "default-src 'self'",
            "base-uri 'self'",
            "form-action 'self'",
            "frame-ancestors 'none'",
            "object-src 'none'",
            "img-src 'self' data:",
            "style-src 'self'",
            "script-src 'self'",
        ],
        'referrer_policy'  => 'no-referrer',
        'frame_options'    => 'DENY', // or SAMEORIGIN
        'permissions'      => "camera=(), microphone=(), geolocation=()",
        'cookie_samesite'  => 'Strict', // Lax/Strict/None
        'cookie_path'      => '/',
        'cookie_domain'    => '',       // atur jika perlu
        'csrf_one_time'    => true,     // token sekali pakai
        'upload_dir'       => __DIR__ . '/../storage/uploads',
        'jwt_default_alg'  => 'HS256',
        'rate_bucket_prefix' => 'rl:',
        'log_file'         => __DIR__ . '/../storage/logs/app.log',
        'allowed_hosts'    => [],       // isi: ['example.com','api.example.com']
    ];

    public static function set(array $overrides): void
    {
        self::$cfg = array_replace(self::$cfg, $overrides);
    }

    /* ============================================================
     * 1) Session & Header Hardening
     * ============================================================ */
    public static function isHttps(): bool
    {
        if (self::$cfg['https_only'] !== null) return (bool) self::$cfg['https_only'];
        return isset($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] === 'on' || $_SERVER['HTTPS'] === '1');
    }

    public static function hardenSession(): void
    {
        $secure = self::isHttps();
        $params = session_get_cookie_params();

        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => self::$cfg['cookie_path'] ?: $params['path'],
            'domain'   => self::$cfg['cookie_domain'] ?: $params['domain'],
            'secure'   => $secure,
            'httponly' => true,
            'samesite' => self::$cfg['cookie_samesite'],
        ]);

        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
        if (!isset($_SESSION['_init_ts'])) {
            session_regenerate_id(true);
            $_SESSION['_init_ts'] = time();
        }
    }

    public static function sendSecureHeaders(?array $extraCspDirectives = null): void
    {
        // Anti sniff & clickjacking
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: ' . self::$cfg['frame_options']);
        header('Referrer-Policy: ' . self::$cfg['referrer_policy']);
        header('Permissions-Policy: ' . self::$cfg['permissions']);

        // CSP
        $csp = $extraCspDirectives ? array_merge(self::$cfg['csp'], $extraCspDirectives) : self::$cfg['csp'];
        header('Content-Security-Policy: ' . implode('; ', $csp));

        // HSTS
        if (self::$cfg['hsts'] && self::isHttps()) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
        }

        // Cache defensif untuk halaman sensitif
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Pragma: no-cache');
        header('Expires: 0');
    }

    /* CSP Builder sederhana */
    public static function cspAdd(string $directive): void
    {
        self::$cfg['csp'][] = $directive;
    }

    /* ============================================================
     * 2) CSRF & Method Guards
     * ============================================================ */
    public static function csrfToken(string $form = 'default'): string
    {
        self::hardenSession();
        $_SESSION['_csrf'] ??= [];
        if (empty($_SESSION['_csrf'][$form])) {
            $_SESSION['_csrf'][$form] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf'][$form];
    }

    public static function verifyCsrf(?string $token, string $form = 'default'): bool
    {
        self::hardenSession();
        $ok = isset($_SESSION['_csrf'][$form]) && self::hashEquals($_SESSION['_csrf'][$form], (string)$token);
        if (self::$cfg['csrf_one_time']) unset($_SESSION['_csrf'][$form]);
        return $ok;
    }

    public static function requirePost(): void
    {
        if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
            http_response_code(405);
            exit('Method Not Allowed');
        }
    }

    public static function checkOrigin(array $allowedHosts = []): void
    {
        if (!isset($_SERVER['HTTP_ORIGIN'])) return;
        $host = parse_url($_SERVER['HTTP_ORIGIN'], PHP_URL_HOST) ?: '';
        $list = $allowedHosts ?: self::$cfg['allowed_hosts'];
        if ($list && !in_array($host, $list, true)) {
            http_response_code(403);
            exit('Origin not allowed');
        }
    }

    public static function checkSameReferrer(): void
    {
        if (!isset($_SERVER['HTTP_REFERER'])) return;
        $refHost = parse_url($_SERVER['HTTP_REFERER'], PHP_URL_HOST) ?: '';
        $host = $_SERVER['HTTP_HOST'] ?? '';
        if ($refHost !== $host) {
            http_response_code(403);
            exit('Cross-site referrer blocked');
        }
    }

    /* ============================================================
     * 3) Validation & Escaping (kontekstual)
     * ============================================================ */
    public static function str(string $value, int $max = 255): string
    {
        $v = trim($value);
        if (mb_strlen($v) > $max) throw new InvalidArgumentException('String too long');
        return $v;
    }

    public static function intVal(string $value, int $min = PHP_INT_MIN, int $max = PHP_INT_MAX): int
    {
        if (!preg_match('/^-?\d+$/', $value)) throw new InvalidArgumentException('Not an integer');
        $n = (int)$value;
        if ($n < $min || $n > $max) throw new InvalidArgumentException('Integer out of range');
        return $n;
    }

    public static function email(string $value): string
    {
        $v = filter_var(trim($value), FILTER_VALIDATE_EMAIL);
        if (!$v) throw new InvalidArgumentException('Invalid email');
        return $v;
    }

    public static function urlWhitelist(string $value, array $allowedHosts): string
    {
        $u = filter_var($value, FILTER_VALIDATE_URL);
        if (!$u) throw new InvalidArgumentException('Invalid URL');
        $host = parse_url($u, PHP_URL_HOST);
        if (!$host || !in_array($host, $allowedHosts, true)) {
            throw new InvalidArgumentException('Host not allowed');
        }
        return $u;
    }

    /* Escaping kontekstual */
    public static function e(?string $s): string
    {
        return htmlspecialchars((string)$s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }

    public static function eAttr(?string $s): string
    {
        return htmlspecialchars((string)$s, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }

    public static function eUrlComponent(?string $s): string
    {
        return rawurlencode((string)$s);
    }

    public static function eJsString(?string $s): string
    {
        // Escape minimal untuk string literal JS
        $s = (string)$s;
        $s = str_replace(["\\",   "'",   "\"",  "\n",  "\r",  "</"], ["\\\\","\\'", "\\\"", "\\n", "\\r", "<\/"], $s);
        return $s;
    }

    public static function eCssIdent(?string $s): string
    {
        // Escape kasar untuk CSS identifier
        return addcslashes((string)$s, "\0..\37!\"#\$%&'()*+,./:;<=>?@[\\]^`{|}~");
    }

    /* ============================================================
     * 4) Password & Auth Helpers
     * ============================================================ */
    public static function hashPassword(string $plain): string
    {
        if (defined('PASSWORD_ARGON2ID')) {
            return password_hash($plain, PASSWORD_ARGON2ID);
        }
        if (defined('PASSWORD_ARGON2I')) {
            return password_hash($plain, PASSWORD_ARGON2I);
        }
        return password_hash($plain, PASSWORD_BCRYPT);
    }

    public static function verifyPassword(string $plain, string $hash): bool
    {
        return password_verify($plain, $hash);
    }

    public static function needsRehash(string $hash): bool
    {
        $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : (defined('PASSWORD_ARGON2I') ? PASSWORD_ARGON2I : PASSWORD_BCRYPT);
        return password_needs_rehash($hash, $algo);
    }

    /* ============================================================
     * 5) Database (PDO) + Helper
     * ============================================================ */
    public static function pdo(array $cfg): PDO
    {
        $dsn = sprintf('mysql:host=%s;dbname=%s;charset=utf8mb4', $cfg['host'], $cfg['db']);
        $pdo = new PDO($dsn, $cfg['user'], $cfg['pass'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        return $pdo;
    }

    public static function run(PDO $pdo, string $sql, array $params = []): PDOStatement
    {
        $stmt = $pdo->prepare($sql);
        foreach ($params as $k => $v) {
            $stmt->bindValue(is_int($k) ? $k + 1 : ':' . $k, $v);
        }
        $stmt->execute();
        return $stmt;
    }

    public static function tx(PDO $pdo, callable $fn)
    {
        try {
            $pdo->beginTransaction();
            $res = $fn($pdo);
            $pdo->commit();
            return $res;
        } catch (Throwable $e) {
            if ($pdo->inTransaction()) $pdo->rollBack();
            throw $e;
        }
    }

    public static function paginate(int $page, int $perPage, int $maxPer = 100): array
    {
        $p = max(1, $page);
        $pp = min(max(1, $perPage), $maxPer);
        return ['limit' => $pp, 'offset' => ($p - 1) * $pp];
    }

    /* ============================================================
     * 6) Upload Aman
     * ============================================================ */
    public static function validateUpload(array $file, array $allowedMime, int $maxBytes): array
    {
        if (!isset($file['error']) || is_array($file['error'])) throw new RuntimeException('Bad upload');
        if ($file['error'] !== UPLOAD_ERR_OK) throw new RuntimeException('Upload error: ' . $file['error']);
        if ($file['size'] > $maxBytes) throw new RuntimeException('File too large');

        $finfo = new finfo(FILEINFO_MIME_TYPE);
        $mime  = $finfo->file($file['tmp_name']) ?: 'application/octet-stream';
        if (!in_array($mime, $allowedMime, true)) throw new RuntimeException('MIME not allowed');

        return ['tmp' => $file['tmp_name'], 'mime' => $mime, 'ext' => self::mimeToExt($mime)];
    }

    public static function moveSafe(string $tmp, ?string $dir, string $ext): string
    {
        $dir = $dir ?: self::$cfg['upload_dir'];
        if (!is_dir($dir)) mkdir($dir, 0700, true);
        $name = bin2hex(random_bytes(16)) . '.' . $ext;
        $path = rtrim($dir, '/\\') . DIRECTORY_SEPARATOR . $name;
        if (!move_uploaded_file($tmp, $path)) throw new RuntimeException('Move failed');
        return $name;
    }

    private static function mimeToExt(string $mime): string
    {
        return [
            'image/jpeg' => 'jpg',
            'image/png'  => 'png',
            'image/gif'  => 'gif',
            'application/pdf' => 'pdf',
            'text/plain' => 'txt',
        ][$mime] ?? 'bin';
    }

    /* ============================================================
     * 7) Rate Limiting (APCu/file)
     * ============================================================ */
    public static function rateLimit(string $key, int $max, int $windowSeconds = 60): bool
    {
        $now = time();
        $k = self::$cfg['rate_bucket_prefix'] . $key;

        if (function_exists('apcu_fetch')) {
            $bucket = apcu_fetch($k, $ok);
            if (!$ok || !is_array($bucket) || $bucket['reset'] < $now) {
                $bucket = ['count' => 0, 'reset' => $now + $windowSeconds];
            }
            if ($bucket['count'] >= $max) return false;
            $bucket['count']++;
            apcu_store($k, $bucket, $windowSeconds + 1);
            return true;
        }

        $file = sys_get_temp_dir() . '/rl_' . sha1($k);
        $bucket = ['count' => 0, 'reset' => $now + $windowSeconds];
        if (file_exists($file)) {
            $bucket = json_decode((string)@file_get_contents($file), true) ?: $bucket;
            if ($bucket['reset'] < $now) $bucket = ['count' => 0, 'reset' => $now + $windowSeconds];
        }
        if ($bucket['count'] >= $max) return false;
        $bucket['count']++;
        @file_put_contents($file, json_encode($bucket), LOCK_EX);
        return true;
    }

    /* ============================================================
     * 8) Redirect & URL Safety
     * ============================================================ */
    public static function safeRedirect(string $url, array $allowedHosts = []): never
    {
        $allowed = $allowedHosts ?: self::$cfg['allowed_hosts'];
        $safe = self::urlWhitelist($url, $allowed);
        header('Location: ' . $safe, true, 302);
        exit;
    }

    /* ============================================================
     * 9) JWT (HMAC) — HS256/HS512
     * ============================================================ */
    public static function jwtEncode(array $payload, string $secret, string $alg = null): string
    {
        $alg = $alg ?? self::$cfg['jwt_default_alg'];
        $header = ['typ' => 'JWT', 'alg' => $alg];
        $segments = [
            self::b64url(json_encode($header, JSON_UNESCAPED_SLASHES)),
            self::b64url(json_encode($payload, JSON_UNESCAPED_SLASHES)),
        ];
        $signingInput = implode('.', $segments);
        $sig = self::jwtSign($signingInput, $secret, $alg);
        $segments[] = self::b64url($sig);
        return implode('.', $segments);
    }

    public static function jwtDecode(string $jwt, string $secret, array $opts = []): array
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) throw new InvalidArgumentException('Invalid JWT');
        [$h64, $p64, $s64] = $parts;
        $header = json_decode(self::b64urlDecode($h64), true);
        $payload = json_decode(self::b64urlDecode($p64), true);
        $sig = self::b64urlDecode($s64);
        $alg = $header['alg'] ?? 'HS256';

        $valid = self::hashEquals(self::jwtSign("$h64.$p64", $secret, $alg), $sig);
        if (!$valid) throw new RuntimeException('Invalid signature');

        // Validasi klaim opsional
        $now = time();
        if (isset($payload['nbf']) && $payload['nbf'] > $now) throw new RuntimeException('Token not active');
        if (isset($payload['iat']) && $payload['iat'] - 300 > $now) throw new RuntimeException('IAT in future');
        if (isset($payload['exp']) && $payload['exp'] < $now) throw new RuntimeException('Token expired');

        if (!empty($opts['aud']) && (($payload['aud'] ?? null) !== $opts['aud'])) {
            throw new RuntimeException('Invalid audience');
        }
        if (!empty($opts['iss']) && (($payload['iss'] ?? null) !== $opts['iss'])) {
            throw new RuntimeException('Invalid issuer');
        }

        return $payload;
    }

    private static function jwtSign(string $input, string $secret, string $alg): string
    {
        return match ($alg) {
            'HS256' => hash_hmac('sha256', $input, $secret, true),
            'HS512' => hash_hmac('sha512', $input, $secret, true),
            default => throw new InvalidArgumentException('Unsupported alg'),
        };
    }

    private static function b64url(string $bin): string
    {
        return rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');
    }

    private static function b64urlDecode(string $str): string
    {
        $re = strtr($str, '-_', '+/');
        return base64_decode($re . str_repeat('=', 3 - (3 + strlen($re)) % 4));
    }

    /* ============================================================
     * 10) Enkripsi simetris: libsodium (ChaCha20-Poly1305) -> fallback AES-256-GCM
     * ============================================================ */
    public static function encrypt(string $plaintext, string $key): string
    {
        // Key harus 32 byte
        $keyBin = hash('sha256', $key, true);

        if (function_exists('sodium_crypto_aead_chacha20poly1305_ietf_encrypt')) {
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_NPUBBYTES);
            $ct = sodium_crypto_aead_chacha20poly1305_ietf_encrypt($plaintext, '', $nonce, $keyBin);
            return 'S1:' . base64_encode($nonce . $ct);
        }

        // OpenSSL AES-256-GCM
        $ivLen = openssl_cipher_iv_length('aes-256-gcm');
        $iv = random_bytes($ivLen);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $keyBin, OPENSSL_RAW_DATA, $iv, $tag, '');
        if ($ct === false) throw new RuntimeException('Encrypt failed');
        return 'O1:' . base64_encode($iv . $tag . $ct);
    }

    public static function decrypt(string $packed, string $key): string
    {
        $keyBin = hash('sha256', $key, true);

        if (str_starts_with($packed, 'S1:')) {
            $bin = base64_decode(substr($packed, 3), true);
            $nonceLen = SODIUM_CRYPTO_AEAD_CHACHA20POLY1305_IETF_NPUBBYTES;
            $nonce = substr($bin, 0, $nonceLen);
            $ct = substr($bin, $nonceLen);
            $pt = sodium_crypto_aead_chacha20poly1305_ietf_decrypt($ct, '', $nonce, $keyBin);
            if ($pt === false) throw new RuntimeException('Decrypt failed');
            return $pt;
        }

        if (str_starts_with($packed, 'O1:')) {
            $bin = base64_decode(substr($packed, 3), true);
            $ivLen = openssl_cipher_iv_length('aes-256-gcm');
            $iv  = substr($bin, 0, $ivLen);
            $tag = substr($bin, $ivLen, 16);
            $ct  = substr($bin, $ivLen + 16);
            $pt = openssl_decrypt($ct, 'aes-256-gcm', $keyBin, OPENSSL_RAW_DATA, $iv, $tag, '');
            if ($pt === false) throw new RuntimeException('Decrypt failed');
            return $pt;
        }

        throw new InvalidArgumentException('Unknown cipher wrapper');
    }

    /* ============================================================
     * 11) HMAC signing & timing-safe compare
     * ============================================================ */
    public static function hmacSign(string $payload, string $secret, string $alg = 'sha256'): string
    {
        return hash_hmac($alg, $payload, $secret);
    }

    public static function hmacVerify(string $payload, string $sig, string $secret, string $alg = 'sha256'): bool
    {
        return self::hashEquals(hash_hmac($alg, $payload, $secret), $sig);
    }

    public static function hashEquals(string $a, string $b): bool
    {
        if (function_exists('hash_equals')) return hash_equals($a, $b);
        // Polyfill sederhana
        $len = strlen($a);
        if ($len !== strlen($b)) return false;
        $res = 0;
        for ($i = 0; $i < $len; $i++) $res |= ord($a[$i]) ^ ord($b[$i]);
        return $res === 0;
    }

    /* ============================================================
     * 12) Random, IP, UA Fingerprint ringan, Nonce store
     * ============================================================ */
    public static function randomToken(int $bytes = 32): string
    {
        return bin2hex(random_bytes($bytes));
    }

    public static function clientIp(): string
    {
        foreach (['HTTP_CF_CONNECTING_IP','HTTP_X_FORWARDED_FOR','HTTP_CLIENT_IP','REMOTE_ADDR'] as $k) {
            if (!empty($_SERVER[$k])) {
                // Ambil ip pertama jika list
                return trim(explode(',', $_SERVER[$k])[0]);
            }
        }
        return '0.0.0.0';
    }

    public static function userAgentHash(): string
    {
        $ua = $_SERVER['HTTP_USER_AGENT'] ?? '';
        return hash('sha256', $ua);
    }

    public static function nonceStore(string $key, int $ttl = 300): string
    {
        self::hardenSession();
        $_SESSION['_nonce'] ??= [];
        $nonce = bin2hex(random_bytes(16));
        $_SESSION['_nonce'][$key] = ['v' => $nonce, 'exp' => time() + $ttl];
        return $nonce;
    }

    public static function nonceCheck(string $key, string $value): bool
    {
        self::hardenSession();
        $rec = $_SESSION['_nonce'][$key] ?? null;
        $ok = $rec && $rec['exp'] >= time() && self::hashEquals($rec['v'], $value);
        unset($_SESSION['_nonce'][$key]);
        return $ok;
    }

    /* ============================================================
     * 13) Logging sederhana
     * ============================================================ */
    public static function log(string $level, string $message, array $ctx = []): void
    {
        $line = sprintf(
            "[%s] %s %s %s %s\n",
            date('c'),
            strtoupper($level),
            self::clientIp(),
            $_SERVER['REQUEST_METHOD'] ?? '-',
            $message . (empty($ctx) ? '' : ' ' . json_encode($ctx, JSON_UNESCAPED_SLASHES))
        );
        $file = self::$cfg['log_file'];
        $dir = dirname($file);
        if (!is_dir($dir)) @mkdir($dir, 0700, true);
        @file_put_contents($file, $line, FILE_APPEND);
    }
}

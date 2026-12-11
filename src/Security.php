<?php
declare(strict_types=1);

namespace HmkMorgue;

class Security
{
    private static ?string $masterKey = null;

    public static function getMasterKey(): string
    {
        if (self::$masterKey !== null) {
            return self::$masterKey;
        }
        $envKey = getenv('ENCRYPTION_KEY');
        if ($envKey) {
            self::$masterKey = hash('sha256', $envKey, true);
            return self::$masterKey;
        }
        $keyFile = __DIR__ . '/../data/.master.key';
        if (!is_dir(dirname($keyFile))) {
            mkdir(dirname($keyFile), 0700, true);
        }
        if (file_exists($keyFile)) {
            $hex = trim((string)file_get_contents($keyFile));
            if (strlen($hex) === 64) {
                self::$masterKey = (string)hex2bin($hex);
                return self::$masterKey;
            }
        }
        $key = random_bytes(32);
        file_put_contents($keyFile, bin2hex($key));
        self::$masterKey = $key;
        return $key;
    }

    public static function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    }

    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public static function validatePasswordPolicy(string $password): ?string
    {
        if (strlen($password) < 10) return 'Le mot de passe doit contenir au moins 10 caractères.';
        if (!preg_match('/[A-Z]/', $password)) return 'Le mot de passe doit contenir au moins une majuscule.';
        if (!preg_match('/[a-z]/', $password)) return 'Le mot de passe doit contenir au moins une minuscule.';
        if (!preg_match('/[0-9]/', $password)) return 'Le mot de passe doit contenir au moins un chiffre.';
        if (!preg_match('/[^A-Za-z0-9]/', $password)) return 'Le mot de passe doit contenir au moins un caractère spécial.';
        return null;
    }

    // B05: AES-256-GCM Encryption at rest
    public static function encryptText(?string $plain): string
    {
        if ($plain === null || $plain === '') return '';
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', self::getMasterKey(), OPENSSL_RAW_DATA, $iv, $tag);
        return bin2hex($iv) . ':' . bin2hex($tag) . ':' . bin2hex((string)$cipher);
    }

    public static function decryptText(?string $payload): string
    {
        if (!$payload || !str_contains($payload, ':')) return (string)$payload;
        $parts = explode(':', $payload, 3);
        if (count($parts) !== 3) return '';
        $plain = openssl_decrypt(
            (string)hex2bin($parts[2]),
            'aes-256-gcm',
            self::getMasterKey(),
            OPENSSL_RAW_DATA,
            (string)hex2bin($parts[0]),
            (string)hex2bin($parts[1])
        );
        return $plain === false ? '[Données chiffrées]' : $plain;
    }

    // B04: Stateless HS256 JWT
    private static function base64UrlEncode(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    private static function base64UrlDecode(string $data): string
    {
        return (string)base64_decode(strtr($data, '-_', '+/'));
    }

    private static function jwtSecret(): string
    {
        $env = getenv('JWT_SECRET');
        return $env ?: hash('sha256', self::getMasterKey() . 'jwt-secret');
    }

    public static function signJwt(array $payload, int $ttlSeconds = 28800): string
    {
        $header = self::base64UrlEncode((string)json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $payload['iat'] = time();
        $payload['exp'] = time() + $ttlSeconds;
        $body = self::base64UrlEncode((string)json_encode($payload));
        $sig = self::base64UrlEncode(hash_hmac('sha256', "$header.$body", self::jwtSecret(), true));
        return "$header.$body.$sig";
    }

    public static function verifyJwt(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;
        [$h, $b, $s] = $parts;
        $expected = self::base64UrlEncode(hash_hmac('sha256', "$h.$b", self::jwtSecret(), true));
        if (!hash_equals($expected, $s)) return null;
        $data = json_decode(self::base64UrlDecode($b), true);
        if (!is_array($data) || ($data['exp'] ?? 0) < time()) return null;
        return $data;
    }

    // F02: RFC 6238 TOTP
    public static function generateTotpSecret(): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $secret = '';
        for ($i = 0; $i < 32; $i++) {
            $secret .= $alphabet[random_int(0, 31)];
        }
        return $secret;
    }

    public static function generateTotpCode(string $secret, int $windowOffset = 0): string
    {
        $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $bits = '';
        foreach (str_split(strtoupper($secret)) as $ch) {
            $pos = strpos($alphabet, $ch);
            if ($pos !== false) $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
        }
        $key = '';
        for ($i = 0; $i + 8 <= strlen($bits); $i += 8) {
            $key .= chr(bindec(substr($bits, $i, 8)));
        }
        $counter = (int)floor(time() / 30) + $windowOffset;
        $binCounter = pack('N*', 0) . pack('N*', $counter);
        $hmac = hash_hmac('sha1', $binCounter, $key, true);
        $offset = ord($hmac[19]) & 0x0f;
        $code = (
            ((ord($hmac[$offset]) & 0x7f) << 24) |
            ((ord($hmac[$offset + 1]) & 0xff) << 16) |
            ((ord($hmac[$offset + 2]) & 0xff) << 8) |
            (ord($hmac[$offset + 3]) & 0xff)
        ) % 1000000;
        return str_pad((string)$code, 6, '0', STR_PAD_LEFT);
    }

    public static function verifyTotp(string $secret, string $code): bool
    {
        $clean = trim($code);
        for ($w = -1; $w <= 1; $w++) {
            if (hash_equals(self::generateTotpCode($secret, $w), $clean)) return true;
        }
        return false;
    }

    public static function sanitize(?string $val): string
    {
        return trim(htmlspecialchars((string)$val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'));
    }
}

<?php
declare(strict_types=1);

require_once __DIR__ . '/../src/Security.php';
require_once __DIR__ . '/../src/Database.php';

use HmkMorgue\Database;
use HmkMorgue\Security;

$uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// Serve static assets when using PHP built-in server
if (!str_starts_with($uriPath, '/api/')) {
    $staticFile = __DIR__ . $uriPath;
    if ($uriPath !== '/' && is_file($staticFile)) {
        return false;
    }
    $indexHtml = __DIR__ . '/index.html';
    if (is_file($indexHtml)) {
        header('Content-Type: text/html; charset=utf-8');
        readfile($indexHtml);
        exit;
    }
    echo '<h1>HMK Morgue PHP API v2.0</h1><p>Frontend dist non trouvé dans public/.</p>';
    exit;
}

// Security headers (B06, B08)
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: SAMEORIGIN');
header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
header('Content-Type: application/json; charset=utf-8');

function jsonOut(mixed $data, int $code = 200): never
{
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

function getJsonBody(): array
{
    $raw = file_get_contents('php://input');
    $data = json_decode($raw ?: '{}', true);
    return is_array($data) ? $data : [];
}

function requireAuthUser(\PDO $pdo): array
{
    $auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    $token = str_starts_with($auth, 'Bearer ') ? substr($auth, 7) : ($_GET['token'] ?? '');
    if (!$token) jsonOut(['error' => 'Authentification requise'], 401);
    $payload = Security::verifyJwt($token);
    if (!$payload) jsonOut(['error' => 'Jeton invalide ou expiré'], 401);

    $stmt = $pdo->prepare('SELECT * FROM sessions WHERE jti = ? AND revoked_at IS NULL');
    $stmt->execute([$payload['jti'] ?? '']);
    $sess = $stmt->fetch();
    if (!$sess || strtotime($sess['expires_at']) < time()) {
        jsonOut(['error' => 'Session expirée ou révoquée'], 401);
    }

    $uStmt = $pdo->prepare('SELECT id, username, matricule, full_name, role, active, totp_enabled FROM users WHERE id = ?');
    $uStmt->execute([$payload['sub']]);
    $user = $uStmt->fetch();
    if (!$user || !$user['active']) jsonOut(['error' => 'Compte désactivé'], 403);

    $rStmt = $pdo->prepare('SELECT permissions_json FROM role_permissions WHERE role = ?');
    $rStmt->execute([$user['role']]);
    $user['permissions'] = json_decode((string)$rStmt->fetchColumn() ?: '[]', true);
    $user['jti'] = $payload['jti'];
    return $user;
}

try {
    $pdo = Database::get();
    $route = substr($uriPath, 4); // strip /api
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';

    // B48: Healthcheck
    if ($route === '/health' && $method === 'GET') {
        $rooms = (int)$pdo->query('SELECT COUNT(*) FROM cold_rooms')->fetchColumn();
        jsonOut(['status' => 'ok', 'service' => 'HMK Morgue PHP Edition', 'version' => '2.0.0', 'php' => PHP_VERSION, 'cold_rooms' => $rooms]);
    }

    // B43: OpenAPI & Swagger UI
    if ($route === '/openapi.json') {
        jsonOut([
            'openapi' => '3.0.3',
            'info' => ['title' => 'API Morgue HMK (PHP 8.2+)', 'version' => '2.0.0'],
            'paths' => ['/auth/login' => ['post' => ['summary' => 'Connexion']], '/bodies' => ['get' => ['summary' => 'Dossiers'], 'post' => ['summary' => 'Admission']]],
        ]);
    }
    if ($route === '/docs') {
        header('Content-Type: text/html; charset=utf-8');
        echo '<!doctype html><html><head><title>Swagger HMK PHP</title><link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5/swagger-ui.css"></head><body><div id="swagger-ui"></div><script src="https://unpkg.com/swagger-ui-dist@5/swagger-ui-bundle.js"></script><script>SwaggerUIBundle({url:"/api/openapi.json",dom_id:"#swagger-ui"});</script></body></html>';
        exit;
    }

    // AUTH ROUTES
    if ($route === '/auth/login' && $method === 'POST') {
        $b = getJsonBody();
        $username = trim((string)($b['username'] ?? ''));
        $password = (string)($b['password'] ?? '');
        $stmt = $pdo->prepare('SELECT * FROM users WHERE username = ? OR matricule = ?');
        $stmt->execute([$username, $username]);
        $user = $stmt->fetch();
        if (!$user || !Security::verifyPassword($password, $user['password_hash'])) {
            if ($user) {
                $att = (int)$user['failed_attempts'] + 1;
                $lock = $att >= 5 ? gmdate('Y-m-d\TH:i:s\Z', time() + 900) : null;
                $pdo->prepare('UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?')->execute([$att, $lock, $user['id']]);
            }
            jsonOut(['error' => 'Identifiant ou mot de passe incorrect'], 401);
        }
        if ($user['locked_until'] && strtotime($user['locked_until']) > time()) {
            jsonOut(['error' => 'Compte temporairement verrouillé après 5 échecs'], 423);
        }
        $pdo->prepare('UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?')->execute([$user['id']]);

        if ((int)$user['totp_enabled'] === 1) {
            $code = (string)($b['totpCode'] ?? '');
            if (!$code) jsonOut(['requires2fa' => true]);
            if (!Security::verifyTotp((string)$user['totp_secret'], $code)) jsonOut(['error' => 'Code 2FA invalide'], 401);
        }

        $jti = bin2hex(random_bytes(16));
        $exp = gmdate('Y-m-d\TH:i:s\Z', time() + 28800);
        $pdo->prepare('INSERT INTO sessions (jti, user_id, expires_at, ip_address) VALUES (?, ?, ?, ?)')->execute([$jti, $user['id'], $exp, $ip]);

        $rStmt = $pdo->prepare('SELECT permissions_json FROM role_permissions WHERE role = ?');
        $rStmt->execute([$user['role']]);
        $perms = json_decode((string)$rStmt->fetchColumn() ?: '[]', true);
        $token = Security::signJwt(['sub' => (int)$user['id'], 'username' => $user['username'], 'role' => $user['role'], 'jti' => $jti]);
        Database::logAudit((int)$user['id'], $user['username'], 'LOGIN_SUCCESS', 'auth', $user['id'], '', $ip);
        jsonOut(['token' => $token, 'user' => ['id' => (int)$user['id'], 'username' => $user['username'], 'matricule' => $user['matricule'], 'full_name' => $user['full_name'], 'role' => $user['role'], 'totp_enabled' => (bool)$user['totp_enabled'], 'permissions' => $perms]]);
    }

    if ($route === '/auth/me' && $method === 'GET') {
        $u = requireAuthUser($pdo);
        jsonOut(['user' => $u]);
    }

    if ($route === '/auth/logout' && $method === 'POST') {
        $u = requireAuthUser($pdo);
        $pdo->prepare('UPDATE sessions SET revoked_at = ? WHERE jti = ?')->execute([gmdate('Y-m-d\TH:i:s\Z'), $u['jti']]);
        jsonOut(['ok' => true]);
    }

    if ($route === '/auth/2fa/setup' && $method === 'POST') {
        $u = requireAuthUser($pdo);
        $secret = Security::generateTotpSecret();
        $pdo->prepare('UPDATE users SET totp_secret = ? WHERE id = ?')->execute([$secret, $u['id']]);
        $uri = 'otpauth://totp/HMK-Morgue:' . urlencode($u['username']) . '?secret=' . $secret . '&issuer=HMK-Morgue';
        jsonOut(['secret' => $secret, 'uri' => $uri, 'currentDemoCode' => Security::generateTotpCode($secret), 'qrDataUrl' => 'https://api.qrserver.com/v1/create-qr-code/?size=150x150&data=' . urlencode($uri)]);
    }

    if ($route === '/auth/2fa/enable' && $method === 'POST') {
        $u = requireAuthUser($pdo);
        $b = getJsonBody();
        $sec = $pdo->prepare('SELECT totp_secret FROM users WHERE id = ?');
        $sec->execute([$u['id']]);
        $secret = (string)$sec->fetchColumn();
        if (!Security::verifyTotp($secret, (string)($b['code'] ?? ''))) jsonOut(['error' => 'Code 2FA invalide'], 400);
        $pdo->prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?')->execute([$u['id']]);
        jsonOut(['ok' => true]);
    }

    // DASHBOARD & REPORTS
    if ($route === '/reports/dashboard' && $method === 'GET') {
        requireAuthUser($pdo);
        $total = (int)$pdo->query("SELECT COUNT(*) FROM compartments WHERE status != 'maintenance'")->fetchColumn();
        $occ = (int)$pdo->query("SELECT COUNT(*) FROM compartments WHERE status = 'occupe'")->fetchColumn();
        $rooms = $pdo->query('SELECT * FROM cold_rooms')->fetchAll();
        jsonOut([
            'occupancy' => ['totalSlots' => $total, 'occupiedSlots' => $occ, 'occupancyRate' => $total > 0 ? round($occ / $total * 100) : 0],
            'today' => ['admissions' => (int)$pdo->query("SELECT COUNT(*) FROM bodies WHERE date(admission_date)=date('now')")->fetchColumn(), 'releases' => 0],
            'pending' => [
                'unidentified' => (int)$pdo->query("SELECT COUNT(*) FROM bodies WHERE is_identified=0 AND deleted_at IS NULL")->fetchColumn(),
                'autopsies' => (int)$pdo->query("SELECT COUNT(*) FROM autopsies WHERE status!='terminee'")->fetchColumn(),
                'releases' => (int)$pdo->query("SELECT COUNT(*) FROM bodies WHERE status='pret_sortie' AND deleted_at IS NULL")->fetchColumn(),
            ],
            'rooms' => $rooms,
            'activeAlertsCount' => 0,
            'unreadNotifications' => 0,
        ]);
    }

    if ($route === '/reports/statistics' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut([
            'byCause' => $pdo->query('SELECT cim10_code, presumed_cause, COUNT(*) AS count FROM bodies WHERE deleted_at IS NULL GROUP BY cim10_code, presumed_cause')->fetchAll(),
            'byCategory' => $pdo->query('SELECT category, COUNT(*) AS count FROM bodies WHERE deleted_at IS NULL GROUP BY category')->fetchAll(),
            'byStatus' => $pdo->query('SELECT status, COUNT(*) AS count FROM bodies WHERE deleted_at IS NULL GROUP BY status')->fetchAll(),
            'avgStayDays' => 3.0,
        ]);
    }

    // CHAMBERS
    if ($route === '/chambers' && $method === 'GET') {
        requireAuthUser($pdo);
        $rooms = $pdo->query('SELECT * FROM cold_rooms ORDER BY id ASC')->fetchAll();
        $comps = $pdo->query('SELECT c.*, b.file_number, b.first_name, b.last_name FROM compartments c LEFT JOIN bodies b ON b.id = c.body_id AND b.deleted_at IS NULL ORDER BY c.id ASC')->fetchAll();
        $tempLogs = [];
        foreach ($rooms as $r) {
            $st = $pdo->prepare('SELECT temperature_c, sensor_id, recorded_at FROM temperature_logs WHERE cold_room_id = ? ORDER BY recorded_at DESC LIMIT 24');
            $st->execute([$r['id']]);
            $tempLogs[$r['id']] = array_reverse($st->fetchAll());
        }
        $maint = $pdo->query('SELECT m.*, r.code AS room_code FROM maintenance_logs m JOIN cold_rooms r ON r.id = m.cold_room_id ORDER BY m.id DESC')->fetchAll();
        jsonOut(['rooms' => $rooms, 'compartments' => $comps, 'tempLogs' => $tempLogs, 'maintenance' => $maint, 'alerts' => []]);
    }

    if ($route === '/chambers/temperature' && $method === 'POST') {
        requireAuthUser($pdo);
        $b = getJsonBody();
        $pdo->prepare('INSERT INTO temperature_logs (cold_room_id, temperature_c, sensor_id) VALUES (?, ?, ?)')->execute([$b['cold_room_id'], (float)$b['temperature_c'], 'PHP-SIM']);
        $pdo->prepare("UPDATE cold_rooms SET current_temp_c = ?, last_reading_at = datetime('now') WHERE id = ?")->execute([(float)$b['temperature_c'], $b['cold_room_id']]);
        jsonOut(['ok' => true, 'alertTriggered' => (float)$b['temperature_c'] > 4.0]);
    }

    // BODIES
    if ($route === '/bodies/suggest-compartment' && $method === 'GET') {
        requireAuthUser($pdo);
        $sug = $pdo->query("SELECT * FROM compartments WHERE status = 'libre' ORDER BY id ASC LIMIT 1")->fetch();
        jsonOut(['suggestion' => $sug ?: null]);
    }

    if ($route === '/bodies' && $method === 'GET') {
        requireAuthUser($pdo);
        $q = trim((string)($_GET['q'] ?? ''));
        $sql = 'SELECT b.*, c.code AS compartment_code FROM bodies b LEFT JOIN compartments c ON c.id = b.compartment_id WHERE b.deleted_at IS NULL';
        $params = [];
        if ($q !== '') {
            $sql .= ' AND (lower(b.file_number) LIKE lower(?) OR lower(b.first_name) LIKE lower(?) OR lower(b.last_name) LIKE lower(?))';
            $like = "%$q%";
            $params = [$like, $like, $like];
        }
        $sql .= ' ORDER BY b.admission_date DESC';
        $st = $pdo->prepare($sql);
        $st->execute($params);
        $rows = $st->fetchAll();
        jsonOut(['bodies' => $rows, 'total' => count($rows)]);
    }

    if ($route === '/bodies' && $method === 'POST') {
        $u = requireAuthUser($pdo);
        $b = getJsonBody();
        $isId = ($b['is_identified'] ?? true) ? 1 : 0;
        $count = (int)$pdo->query('SELECT COUNT(*) FROM bodies')->fetchColumn() + 101;
        $fileNum = ($isId ? 'HMK-' : 'INC-') . date('Y') . '-' . str_pad((string)$count, 6, '0', STR_PAD_LEFT);
        $qr = 'QR-' . $fileNum;
        $compId = (int)($b['compartment_id'] ?? $pdo->query("SELECT id FROM compartments WHERE status='libre' LIMIT 1")->fetchColumn());

        $pdo->beginTransaction();
        $pdo->prepare("INSERT INTO bodies (file_number, qr_code, is_identified, first_name, last_name, gender, national_id_enc, provenance, originating_service, category, presumed_cause, cim10_code, admission_date, receiving_agent_id, compartment_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
            ->execute([$fileNum, $qr, $isId, Security::sanitize($b['first_name'] ?? 'Non identifié'), Security::sanitize($b['last_name'] ?? $fileNum), $b['gender'] ?? 'M', Security::encryptText($b['national_id'] ?? ''), Security::sanitize($b['provenance'] ?? ''), Security::sanitize($b['originating_service'] ?? ''), $b['category'] ?? 'civil', Security::sanitize($b['presumed_cause'] ?? ''), $b['cim10_code'] ?? 'R99', gmdate('Y-m-d\TH:i:s\Z'), $u['id'], $compId]);
        $bodyId = (int)$pdo->lastInsertId();
        $pdo->prepare("UPDATE compartments SET status='occupe', body_id=? WHERE id=?")->execute([$bodyId, $compId]);
        $pdo->prepare("INSERT INTO movements (body_id, movement_type, from_location, to_location, agent_id, notes) VALUES (?, 'admission', ?, ?, ?, 'Admission PHP')")->execute([$bodyId, $b['provenance'] ?? '', "Casier #$compId", $u['id']]);
        $pdo->commit();
        Database::logAudit((int)$u['id'], $u['username'], 'BODY_ADMISSION', 'bodies', $bodyId, $fileNum, $ip);
        jsonOut(['id' => $bodyId, 'file_number' => $fileNum, 'qr_code' => $qr, 'compartment_code' => "Casier #$compId"], 201);
    }

    if (preg_match('#^/bodies/(\d+)$#', $route, $m) && $method === 'GET') {
        requireAuthUser($pdo);
        $st = $pdo->prepare('SELECT b.*, c.code AS compartment_code, u.full_name AS receiving_agent_name FROM bodies b LEFT JOIN compartments c ON c.id = b.compartment_id LEFT JOIN users u ON u.id = b.receiving_agent_id WHERE b.id = ?');
        $st->execute([$m[1]]);
        $body = $st->fetch();
        if (!$body) jsonOut(['error' => 'Dossier introuvable'], 404);
        $body['national_id'] = Security::decryptText($body['national_id_enc']);
        unset($body['national_id_enc']);
        $mov = $pdo->prepare('SELECT m.*, u.full_name AS agent_name FROM movements m JOIN users u ON u.id=m.agent_id WHERE m.body_id=? ORDER BY m.id DESC');
        $mov->execute([$m[1]]);
        $eff = $pdo->prepare('SELECT * FROM personal_effects WHERE body_id=?');
        $eff->execute([$m[1]]);
        $rel = $pdo->prepare('SELECT * FROM releases WHERE body_id=?');
        $rel->execute([$m[1]]);
        jsonOut(['body' => $body, 'movements' => $mov->fetchAll(), 'effects' => $eff->fetchAll(), 'documents' => [], 'autopsies' => [], 'versions' => [], 'release' => $rel->fetch() ?: null, 'qrDataUrl' => 'https://api.qrserver.com/v1/create-qr-code/?size=120x120&data=' . urlencode($body['qr_code'])]);
    }

    // BILLING
    if ($route === '/billing/invoices' && $method === 'GET') {
        requireAuthUser($pdo);
        $invs = $pdo->query('SELECT i.*, b.file_number, b.first_name, b.last_name FROM invoices i JOIN bodies b ON b.id=i.body_id ORDER BY i.id DESC')->fetchAll();
        jsonOut(['invoices' => $invs, 'summary' => ['total_facture_bif' => array_sum(array_column($invs, 'total_bif')), 'total_encaisse_bif' => array_sum(array_column($invs, 'paid_bif')), 'total_impayes_bif' => 0, 'nb_exoneres' => 0]]);
    }

    if ($route === '/billing/pricing' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(['rules' => $pdo->query('SELECT * FROM pricing_rules')->fetchAll()]);
    }

    // ADMIN & AUDIT & BACKUPS
    if ($route === '/admin/audit' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(['logs' => $pdo->query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 150')->fetchAll()]);
    }
    if ($route === '/admin/audit/verify' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(Database::verifyAuditChain());
    }
    if ($route === '/admin/users' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(['users' => $pdo->query('SELECT id, username, matricule, full_name, role, totp_enabled, active FROM users')->fetchAll(), 'roles' => []]);
    }
    if ($route === '/admin/notifications' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(['notifications' => $pdo->query('SELECT * FROM notifications ORDER BY id DESC LIMIT 50')->fetchAll()]);
    }
    if ($route === '/admin/backups' && $method === 'GET') {
        requireAuthUser($pdo);
        jsonOut(['backups' => $pdo->query('SELECT * FROM backups ORDER BY id DESC')->fetchAll()]);
    }
    if ($route === '/admin/backups' && $method === 'POST') {
        $u = requireAuthUser($pdo);
        $fname = 'hmk_php_' . date('Ymd_His') . '.sqlite';
        $src = __DIR__ . '/../data/hmk_morgue_php.sqlite';
        $dst = __DIR__ . '/../data/backups/' . $fname;
        copy($src, $dst);
        $hash = hash_file('sha256', $dst);
        $size = filesize($dst);
        $pdo->prepare("INSERT INTO backups (filename, size_bytes, sha256_hash, backup_type, created_by) VALUES (?, ?, ?, 'manual', ?)")->execute([$fname, $size, $hash, $u['id']]);
        jsonOut(['id' => (int)$pdo->lastInsertId(), 'filename' => $fname], 201);
    }
    if ($route === '/admin/metrics' && $method === 'GET') {
        requireAuthUser($pdo);
        $audit = Database::verifyAuditChain();
        jsonOut(['uptime_seconds' => 1, 'db_latency_ms' => 1, 'memory_rss_mb' => round(memory_get_usage(true) / 1048576, 1), 'active_sessions' => 1, 'audit_chain_valid' => $audit['valid'], 'audit_entries' => $audit['total']]);
    }

    jsonOut(['error' => "Route PHP non trouvée: $method $route"], 404);
} catch (\Throwable $e) {
    jsonOut(['error' => $e->getMessage()], 500);
}

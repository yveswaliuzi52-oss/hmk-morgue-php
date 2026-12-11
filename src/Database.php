<?php
declare(strict_types=1);

namespace HmkMorgue;

use PDO;

class Database
{
    private static ?PDO $pdo = null;

    public static function get(): PDO
    {
        if (self::$pdo !== null) {
            return self::$pdo;
        }
        $dataDir = __DIR__ . '/../data';
        if (!is_dir($dataDir)) mkdir($dataDir, 0755, true);
        if (!is_dir($dataDir . '/uploads')) mkdir($dataDir . '/uploads', 0755, true);
        if (!is_dir($dataDir . '/backups')) mkdir($dataDir . '/backups', 0755, true);

        $dsn = getenv('DB_DSN') ?: ('sqlite:' . $dataDir . '/hmk_morgue_php.sqlite');
        $user = getenv('DB_USER') ?: null;
        $pass = getenv('DB_PASS') ?: null;

        $pdo = new PDO($dsn, $user, $pass, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);

        if (str_starts_with($dsn, 'sqlite:')) {
            $pdo->exec('PRAGMA journal_mode = WAL;');
            $pdo->exec('PRAGMA foreign_keys = ON;');
        }

        self::$pdo = $pdo;
        self::initSchema($pdo);
        return $pdo;
    }

    private static function initSchema(PDO $pdo): void
    {
        $pdo->exec("
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                matricule TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                role TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_changed_at TEXT NOT NULL,
                password_history_json TEXT NOT NULL DEFAULT '[]',
                totp_secret TEXT,
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                jti TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS role_permissions (
                role TEXT PRIMARY KEY,
                permissions_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cold_rooms (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                capacity INTEGER NOT NULL,
                target_temp_c REAL NOT NULL DEFAULT 2.0,
                min_temp_c REAL NOT NULL DEFAULT 0.0,
                max_temp_c REAL NOT NULL DEFAULT 4.0,
                current_temp_c REAL NOT NULL DEFAULT 2.2,
                status TEXT NOT NULL DEFAULT 'actif',
                last_reading_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS compartments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cold_room_id INTEGER NOT NULL,
                code TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL DEFAULT 'libre',
                body_id INTEGER,
                notes TEXT
            );
            CREATE TABLE IF NOT EXISTS temperature_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cold_room_id INTEGER NOT NULL,
                temperature_c REAL NOT NULL,
                sensor_id TEXT NOT NULL DEFAULT 'SIM-01',
                recorded_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS maintenance_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cold_room_id INTEGER NOT NULL,
                type TEXT NOT NULL,
                description TEXT NOT NULL,
                technician TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'planifiee',
                scheduled_date TEXT NOT NULL,
                completed_date TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS bodies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_number TEXT UNIQUE NOT NULL,
                qr_code TEXT UNIQUE NOT NULL,
                is_identified INTEGER NOT NULL DEFAULT 1,
                first_name TEXT NOT NULL,
                last_name TEXT NOT NULL,
                gender TEXT NOT NULL DEFAULT 'M',
                date_of_birth TEXT,
                national_id_enc TEXT,
                provenance TEXT NOT NULL,
                originating_service TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'civil',
                presumed_cause TEXT NOT NULL,
                cim10_code TEXT NOT NULL DEFAULT 'R99',
                admission_date TEXT NOT NULL,
                receiving_agent_id INTEGER NOT NULL,
                compartment_id INTEGER,
                status TEXT NOT NULL DEFAULT 'en_conservation',
                expected_days INTEGER NOT NULL DEFAULT 7,
                distinguishing_marks TEXT,
                confidential_notes_enc TEXT,
                archived_at TEXT,
                deleted_at TEXT,
                deleted_by INTEGER,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS body_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER NOT NULL,
                version_num INTEGER NOT NULL,
                snapshot_json TEXT NOT NULL,
                changed_by INTEGER NOT NULL,
                change_reason TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS personal_effects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER NOT NULL,
                category TEXT NOT NULL,
                description TEXT NOT NULL,
                condition_state TEXT NOT NULL DEFAULT 'bon',
                estimated_value TEXT,
                status TEXT NOT NULL DEFAULT 'conserve',
                restituted_to TEXT,
                restituted_at TEXT,
                restituted_by INTEGER,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS documents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER NOT NULL,
                doc_type TEXT NOT NULL,
                original_name TEXT NOT NULL,
                mime_type TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                encrypted_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                uploaded_by INTEGER NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS movements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER NOT NULL,
                movement_type TEXT NOT NULL,
                from_location TEXT,
                to_location TEXT NOT NULL,
                agent_id INTEGER NOT NULL,
                notes TEXT,
                moved_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS autopsies (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER NOT NULL,
                request_type TEXT NOT NULL,
                magistrate_or_requester TEXT NOT NULL,
                doctor_id INTEGER,
                status TEXT NOT NULL DEFAULT 'demandee',
                findings_enc TEXT,
                requested_at TEXT NOT NULL DEFAULT (datetime('now')),
                completed_at TEXT
            );
            CREATE TABLE IF NOT EXISTS releases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                body_id INTEGER UNIQUE NOT NULL,
                release_type TEXT NOT NULL,
                workflow_status TEXT NOT NULL DEFAULT 'demande',
                claimant_name TEXT NOT NULL,
                claimant_id_num_enc TEXT NOT NULL,
                claimant_phone TEXT,
                claimant_relation TEXT,
                destination_facility TEXT,
                agent1_id INTEGER,
                agent1_verified_at TEXT,
                agent2_id INTEGER,
                agent2_verified_at TEXT,
                qr_verified INTEGER NOT NULL DEFAULT 0,
                claimant_sig_enc TEXT,
                agent_sig_enc TEXT,
                signature_hash TEXT,
                signed_at TEXT,
                authorized_by INTEGER,
                released_at TEXT
            );
            CREATE TABLE IF NOT EXISTS pricing_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT UNIQUE NOT NULL,
                label_fr TEXT NOT NULL,
                label_rn TEXT NOT NULL,
                label_en TEXT NOT NULL,
                unit_price_bif INTEGER NOT NULL,
                unit_type TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS invoices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                invoice_number TEXT UNIQUE NOT NULL,
                body_id INTEGER NOT NULL,
                days_stored INTEGER NOT NULL,
                base_amount_bif INTEGER NOT NULL,
                services_json TEXT NOT NULL DEFAULT '[]',
                discount_bif INTEGER NOT NULL DEFAULT 0,
                exemption_type TEXT NOT NULL DEFAULT 'aucune',
                total_bif INTEGER NOT NULL,
                paid_bif INTEGER NOT NULL DEFAULT 0,
                payment_method TEXT DEFAULT 'especes',
                payment_ref TEXT,
                status TEXT NOT NULL DEFAULT 'en_attente',
                created_by INTEGER NOT NULL,
                paid_at TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                target_role TEXT,
                channel TEXT NOT NULL DEFAULT 'app',
                severity TEXT NOT NULL DEFAULT 'info',
                title TEXT NOT NULL,
                message TEXT NOT NULL,
                recipient_contact TEXT,
                is_read INTEGER NOT NULL DEFAULT 0,
                delivery_status TEXT NOT NULL DEFAULT 'envoye',
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                user_id INTEGER,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                entity TEXT NOT NULL,
                entity_id TEXT,
                details TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS backups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                sha256_hash TEXT NOT NULL,
                backup_type TEXT NOT NULL DEFAULT 'manual',
                status TEXT NOT NULL DEFAULT 'succes',
                created_by INTEGER,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS system_settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL,
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
        ");

        $count = (int)$pdo->query('SELECT COUNT(*) FROM users')->fetchColumn();
        if ($count === 0) {
            self::seed($pdo);
        }
    }

    public static function logAudit(?int $userId, string $username, string $action, string $entity, $entityId = null, string $details = '', string $ip = '127.0.0.1'): void
    {
        $pdo = self::get();
        $last = $pdo->query('SELECT record_hash FROM audit_logs ORDER BY id DESC LIMIT 1')->fetchColumn();
        $prevHash = $last ?: str_repeat('0', 64);
        $createdAt = gmdate('Y-m-d\TH:i:s\Z');
        $payload = "{$prevHash}|" . ($userId ?? '') . "|{$username}|{$action}|{$entity}|" . ($entityId ?? '') . "|{$details}|{$createdAt}";
        $recordHash = hash('sha256', $payload);

        $stmt = $pdo->prepare('INSERT INTO audit_logs (prev_hash, record_hash, user_id, username, action, entity, entity_id, details, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)');
        $stmt->execute([$prevHash, $recordHash, $userId, $username, $action, $entity, $entityId !== null ? (string)$entityId : null, $details, $ip, $createdAt]);
    }

    public static function verifyAuditChain(): array
    {
        $pdo = self::get();
        $rows = $pdo->query('SELECT * FROM audit_logs ORDER BY id ASC')->fetchAll();
        $expectedPrev = str_repeat('0', 64);
        foreach ($rows as $r) {
            if ($r['prev_hash'] !== $expectedPrev) {
                return ['valid' => false, 'total' => count($rows), 'brokenAtId' => $r['id'], 'reason' => 'Chaîne prev_hash rompue'];
            }
            $payload = "{$r['prev_hash']}|" . ($r['user_id'] ?? '') . "|{$r['username']}|{$r['action']}|{$r['entity']}|" . ($r['entity_id'] ?? '') . "|" . ($r['details'] ?? '') . "|{$r['created_at']}";
            if ($r['record_hash'] !== hash('sha256', $payload)) {
                return ['valid' => false, 'total' => count($rows), 'brokenAtId' => $r['id'], 'reason' => 'Empreinte SHA-256 invalide'];
            }
            $expectedPrev = $r['record_hash'];
        }
        return ['valid' => true, 'total' => count($rows), 'lastHash' => $expectedPrev];
    }

    private static function seed(PDO $pdo): void
    {
        $hash = Security::hashPassword('Hmk@2026!Secure');
        $now = gmdate('Y-m-d\TH:i:s\Z');

        $users = [
            ['admin', 'HMK-ADM-001', 'Col. Dr. Jean-Bosco Ndayishimiye', 'administrateur'],
            ['agent1', 'HMK-AGT-014', 'Adj. Emmanuel Nkurunziza', 'agent'],
            ['agent2', 'HMK-AGT-022', 'Sgt. Aline Uwimana', 'agent'],
            ['legiste', 'HMK-MED-005', 'Maj. Dr. Nadine Bizimana', 'medecin_legiste'],
            ['comptable', 'HMK-CPT-008', 'Cne. Patrick Hakizimana', 'comptable'],
            ['direction', 'HMK-DIR-001', 'Gén. Dr. Salvator Niyonzima', 'direction'],
        ];
        $stmtU = $pdo->prepare('INSERT INTO users (username, matricule, full_name, role, password_hash, password_changed_at, password_history_json, totp_secret) VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
        foreach ($users as $u) {
            $stmtU->execute([$u[0], $u[1], $u[2], $u[3], $hash, $now, json_encode([$hash]), Security::generateTotpSecret()]);
        }

        $roles = [
            'administrateur' => ['dashboard', 'admissions', 'bodies', 'chambers', 'autopsies', 'releases', 'billing', 'reports', 'admin', 'confidential'],
            'agent' => ['dashboard', 'admissions', 'bodies', 'chambers', 'releases'],
            'medecin_legiste' => ['dashboard', 'bodies', 'chambers', 'autopsies', 'reports', 'confidential'],
            'comptable' => ['dashboard', 'bodies', 'billing', 'reports'],
            'direction' => ['dashboard', 'bodies', 'chambers', 'reports', 'admin', 'confidential'],
        ];
        $stmtR = $pdo->prepare('INSERT INTO role_permissions (role, permissions_json) VALUES (?, ?)');
        foreach ($roles as $r => $p) $stmtR->execute([$r, json_encode($p)]);

        $rooms = [
            ['CF-A', 'Chambre Froide A (Standard)', 12, 2.0, 2.1],
            ['CF-B', 'Chambre Froide B (Médico-Légal / Militaire)', 8, 1.5, 1.8],
            ['CF-C', 'Chambre Froide C (Longue Conservation)', 6, -2.0, -1.7],
        ];
        $stmtRoom = $pdo->prepare('INSERT INTO cold_rooms (code, name, capacity, target_temp_c, min_temp_c, max_temp_c, current_temp_c) VALUES (?, ?, ?, ?, ?, ?, ?)');
        $stmtComp = $pdo->prepare('INSERT INTO compartments (cold_room_id, code, status) VALUES (?, ?, ?)');
        $stmtTemp = $pdo->prepare('INSERT INTO temperature_logs (cold_room_id, temperature_c, sensor_id, recorded_at) VALUES (?, ?, ?, ?)');

        foreach ($rooms as $idx => $rm) {
            $stmtRoom->execute([$rm[0], $rm[1], $rm[2], $rm[3], $rm[3] - 2.0, $rm[3] + 2.5, $rm[4]]);
            $roomId = (int)$pdo->lastInsertId();
            for ($i = 1; $i <= $rm[2]; $i++) {
                $code = $rm[0] . '-' . str_pad((string)$i, 2, '0', STR_PAD_LEFT);
                $status = ($idx === 0 && $i === 12) ? 'maintenance' : 'libre';
                $stmtComp->execute([$roomId, $code, $status]);
            }
            for ($m = 11; $m >= 0; $m--) {
                $t = gmdate('Y-m-d\TH:i:s\Z', time() - $m * 300);
                $stmtTemp->execute([$roomId, round($rm[4] + (($m % 3) - 1) * 0.2, 1), 'CAPTEUR-' . $rm[0], $t]);
            }
        }

        $prices = [
            ['CONS_JOUR', 'Conservation chambre froide (par jour)', 'Kubika mu cumba gikonje (ku munsi)', 'Cold storage (per day)', 15000, 'par_jour'],
            ['PREP_CORPS', 'Préparation et soins de conservation', 'Gutegura no gusukura umubiri', 'Body preparation & care', 45000, 'forfait'],
            ['AUTOPSIE', 'Acte médico-légal / Autopsie', 'Gusuzuma umubiri mu mategeko', 'Forensic autopsy', 120000, 'forfait'],
        ];
        $stmtP = $pdo->prepare('INSERT INTO pricing_rules (code, label_fr, label_rn, label_en, unit_price_bif, unit_type) VALUES (?, ?, ?, ?, ?, ?)');
        foreach ($prices as $p) $stmtP->execute($p);

        // Seed 2 initial bodies
        $comp1 = $pdo->query("SELECT id FROM compartments WHERE code='CF-A-01'")->fetchColumn();
        $pdo->prepare("INSERT INTO bodies (file_number, qr_code, is_identified, first_name, last_name, gender, provenance, originating_service, category, presumed_cause, cim10_code, admission_date, receiving_agent_id, compartment_id, status) VALUES (?, ?, 1, 'Théophile', 'Nduwimana', 'M', 'Urgences HMK', 'Réanimation', 'civil', 'Arrêt cardio-respiratoire', 'I46.9', ?, 2, ?, 'en_conservation')")
            ->execute(['HMK-2026-000101', 'QR-HMK-2026-000101', gmdate('Y-m-d\TH:i:s\Z', time() - 3 * 86400), $comp1]);
        $b1 = (int)$pdo->lastInsertId();
        $pdo->prepare("UPDATE compartments SET status='occupe', body_id=? WHERE id=?")->execute([$b1, $comp1]);
        $pdo->prepare("INSERT INTO movements (body_id, movement_type, from_location, to_location, agent_id, notes) VALUES (?, 'admission', 'Urgences HMK', 'CF-A-01', 2, 'Admission initiale')")->execute([$b1]);
        $pdo->prepare("INSERT INTO invoices (invoice_number, body_id, days_stored, base_amount_bif, total_bif, created_by) VALUES ('FAC-2026-00001', ?, 3, 45000, 45000, 5)")->execute([$b1]);

        $pdo->prepare("INSERT INTO system_settings (key, value_json) VALUES ('max_conservation_days', '15')")->execute();
        self::logAudit(1, 'admin', 'SYSTEM_INIT', 'system', null, 'Initialisation base PHP HMK Morgue v2.0');
    }
}

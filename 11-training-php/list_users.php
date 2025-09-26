<?php
require 'vendor/autoload.php';
use Predis\Client;

// -----------------------------
// Session cookie hardening
// call BEFORE session_start() if you can
// -----------------------------
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '', // set your domain in production
    'secure' => false, // set true in production with HTTPS
    'httponly' => true,
    'samesite' => 'Strict'
]);

session_start();

// ===========================
// 1. Kết nối Redis
// ===========================
$redis = new Client([
    'scheme' => 'tcp',
    'host' => 'my_redis',
    'port' => 6379,
]);

require_once 'models/UserModel.php';
$userModel = new UserModel();

// ---------------------------
// Helper: escape output
// ---------------------------
function e($v) {
    return htmlspecialchars($v ?? '', ENT_QUOTES, 'UTF-8');
}

// ===========================
// 2. Kiểm tra login_token (cookie có thể là auth_token hoặc token)
// ===========================
$token = $_COOKIE['auth_token'] ?? $_COOKIE['token'] ?? null;

// validate token format (assume server uses hex token, 64 chars for 32 bytes)
if (empty($token) || !preg_match('/^[0-9a-f]{32,128}$/i', $token)) {
    header('Location: login.php');
    exit;
}

$userId = $redis->get("login_token:$token");

if (!$userId) {
    header('Location: login.php');
    exit;
}

// Optional: lấy thông tin user từ DB hoặc Redis (escape khi hiển thị)
$currentUser = $redis->get("user:$userId:id") ?: $userId;

// ===========================
// 3. Xử lý tìm kiếm (sanitize & whitelist input)
// ===========================
// We will whitelist characters: letters, numbers, spaces, dash, underscore.
// limit length to avoid huge payload.
$searchKeyword = '';
if (!empty($_GET['keyword'])) {
    $raw = (string) $_GET['keyword'];
    // limit length
    if (mb_strlen($raw) > 200) {
        $raw = mb_substr($raw, 0, 200);
    }
    // whitelist: keep only reasonable chars to reduce SQL injection risk if model is unsafe
    $kw = preg_replace('/[^\p{L}\p{N}\s\-\_\.]/u', '', $raw);
    $kw = trim($kw);
    if ($kw !== '') {
        $searchKeyword = $kw;
    }
}

// Prepare params for model.
// Best practice: UserModel::getUsers should use prepared statements and accept a parameterized keyword.
// Here we pass a safe, normalized keyword.
$params = [];
if ($searchKeyword !== '') {
    // send a clean keyword; model should use it in prepared statement with LIKE "%...%"
    $params['keyword'] = $searchKeyword;
}

// ===========================
// 4. Lấy danh sách users từ DB (model phải dùng prepared statements)
// ===========================
$users = $userModel->getUsers($params); // assume model uses prepared statements

// ===========================
// 5. Generate CSRF token for actions on this page (if not exists)
// store in session and (optionally) in redis if you want single-use tokens
// ===========================
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['csrf_token'];
?>
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>List users</title>
    <?php include 'views/meta.php' ?>
</head>
<body>
    <?php include 'views/header.php'?>
  
    <div class="container">
        <?php if (!empty($users) && is_array($users)) { ?>
            <div class="alert alert-warning" role="alert">
                List of users!
                <?php if ($searchKeyword !== ''): ?>
                    <div>Search: <strong><?php echo e($searchKeyword); ?></strong></div>
                <?php endif; ?>
            </div>

            <table class="table table-striped">
                <thead>
                    <tr>
                        <th scope="col">ID</th>
                        <th scope="col">Username</th>
                        <th scope="col">Fullname</th>
                        <th scope="col">Type</th>
                        <th scope="col">Actions</th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ($users as $user) { 
                        // ensure user is array and has expected keys
                        if (!is_array($user)) continue;
                        $uid = isset($user['id']) ? (string)$user['id'] : '';
                        // choose sensible fields; fallback to empty string
                        $username = $user['username'] ?? $user['name'] ?? '';
                        $fullname = $user['fullname'] ?? $user['display_name'] ?? $user['name'] ?? '';
                        $type = $user['type'] ?? '';
                    ?>
                        <tr>
                            <th scope="row"><?php echo e($uid); ?></th>
                            <td><?php echo e($username); ?></td>
                            <td><?php echo e($fullname); ?></td>
                            <td><?php echo e($type); ?></td>
                            <td>
                                <!-- Edit & View: safe id via urlencode -->
                                <a href="form_user.php?id=<?php echo urlencode($uid); ?>">
                                    <i class="fa fa-pencil-square-o" aria-hidden="true" title="Update"></i>
                                </a>
                                <a href="view_user.php?id=<?php echo urlencode($uid); ?>">
                                    <i class="fa fa-eye" aria-hidden="true" title="View"></i>
                                </a>

                                <!-- Delete: use POST form with CSRF token to avoid token-in-URL and GET side-effects -->
                                <form method="POST" action="delete_user.php" style="display:inline" onsubmit="return confirm('Are you sure you want to delete this user?');">
                                    <input type="hidden" name="id" value="<?php echo e($uid); ?>">
                                    <input type="hidden" name="csrf_token" value="<?php echo e($csrfToken); ?>">
                                    <button type="submit" class="btn btn-link" style="padding:0; border:0; background:none;" title="Delete">
                                        <i class="fa fa-eraser" aria-hidden="true"></i>
                                    </button>
                                </form>
                            </td>
                        </tr>
                    <?php } ?>
                </tbody>
            </table>
        <?php } else { ?>
            <div class="alert alert-dark" role="alert">
                No users found!
            </div>
        <?php } ?>
    </div>
</body>
</html>

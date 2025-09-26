<?php
require_once 'BaseModel.php';

class UserModel extends BaseModel {

    /**
     * Lấy user theo ID - AN TOÀN
     */
    public function findUserById($id) {
        $stmt = self::$_connection->prepare("SELECT id, name, fullname, email, type FROM users WHERE id = ?");
        $stmt->bind_param("i", $id);
        $stmt->execute();
        $result = $stmt->get_result();

        return $result->fetch_all(MYSQLI_ASSOC);
    }

    /**
     * Tìm user theo keyword - AN TOÀN
     */
    public function findUser($keyword) {
        $keyword = "%{$keyword}%";

        $stmt = self::$_connection->prepare(
            "SELECT id, name, fullname, email FROM users 
             WHERE name LIKE ? OR email LIKE ?"
        );
        $stmt->bind_param("ss", $keyword, $keyword);
        $stmt->execute();
        $result = $stmt->get_result();

        return $result->fetch_all(MYSQLI_ASSOC);
    }

    /**
     * Xác thực đăng nhập - AN TOÀN
     */
    public function auth($userName, $password) {
        $stmt = self::$_connection->prepare(
            "SELECT id, name, password FROM users WHERE name = ? LIMIT 1"
        );
        $stmt->bind_param("s", $userName);
        $stmt->execute();
        $result = $stmt->get_result();
        $user = $result->fetch_assoc();

        // Kiểm tra password
        if ($user && password_verify($password, $user['password'])) {
            return $user;
        }
        return null;
    }

    /**
     * Xóa user theo ID - AN TOÀN
     */
    public function deleteUserById($id) {
        $stmt = self::$_connection->prepare("DELETE FROM users WHERE id = ?");
        $stmt->bind_param("i", $id);
        return $stmt->execute();
    }

    /**
     * Cập nhật user - AN TOÀN
     */
    public function updateUser($input) {
        $fields = [];
        $params = [];
        $types = "";

        // Validate dữ liệu
        if (!empty($input['name'])) {
            $fields[] = "name = ?";
            $params[] = $input['name'];
            $types .= "s";
        }

        if (!empty($input['password'])) {
            $fields[] = "password = ?";
            $params[] = password_hash($input['password'], PASSWORD_DEFAULT);
            $types .= "s";
        }

        if (empty($fields)) {
            return false; // Không có dữ liệu để update
        }

        $sql = "UPDATE users SET " . implode(", ", $fields) . " WHERE id = ?";
        $params[] = (int)$input['id'];
        $types .= "i";

        $stmt = self::$_connection->prepare($sql);
        $stmt->bind_param($types, ...$params);

        return $stmt->execute();
    }

    /**
     * Thêm user mới - AN TOÀN
     */
    public function insertUser($input) {
        $stmt = self::$_connection->prepare(
            "INSERT INTO users (name, password) VALUES (?, ?)"
        );
        $hashedPassword = password_hash($input['password'], PASSWORD_DEFAULT);
        $stmt->bind_param("ss", $input['name'], $hashedPassword);

        return $stmt->execute();
    }

    /**
     * Lấy danh sách users (có tìm kiếm) - AN TOÀN
     */
    public function getUsers($params = []) {
        if (!empty($params['keyword'])) {
            $keyword = "%{$params['keyword']}%";

            $stmt = self::$_connection->prepare("SELECT id, name, fullname, email, type FROM users WHERE name LIKE ?");
            $stmt->bind_param("s", $keyword);
            $stmt->execute();
            $result = $stmt->get_result();

            return $result->fetch_all(MYSQLI_ASSOC);
        } else {
            $sql = 'SELECT id, name, fullname, email, type FROM users';
            return $this->select($sql);
        }
    }
}

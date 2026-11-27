-- BIT3360 Database Security prototype: student-record database (MySQL 8)
-- Run as root:  mysql -u root -p < 01_schema_and_data.sql
DROP DATABASE IF EXISTS student_records;
CREATE DATABASE student_records CHARACTER SET utf8mb4;
USE student_records;

CREATE TABLE students (
  student_id   INT AUTO_INCREMENT PRIMARY KEY,
  full_name    VARCHAR(80) NOT NULL,
  programme    VARCHAR(60) NOT NULL,
  email        VARCHAR(100) NOT NULL,
  national_id  VARCHAR(20) NOT NULL          -- sensitive column
);

CREATE TABLE grades (
  grade_id    INT AUTO_INCREMENT PRIMARY KEY,
  student_id  INT NOT NULL,
  course_code VARCHAR(10) NOT NULL,
  mark        DECIMAL(5,2) NOT NULL CHECK (mark BETWEEN 0 AND 100),
  FOREIGN KEY (student_id) REFERENCES students(student_id)
);

CREATE TABLE app_users (                      -- login table for the demo app
  username      VARCHAR(40) PRIMARY KEY,
  password_hash CHAR(64) NOT NULL,            -- salted SHA-256 (hex)
  salt          CHAR(32) NOT NULL,
  role          ENUM('registrar','lecturer','student') NOT NULL
);

CREATE TABLE audit_log (                      -- extra measure: audit trail
  log_id     INT AUTO_INCREMENT PRIMARY KEY,
  event_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  db_user    VARCHAR(80),
  action     VARCHAR(10),
  table_name VARCHAR(30),
  record_id  INT,
  old_value  VARCHAR(255),
  new_value  VARCHAR(255)
);

-- Sample data (fictional)
INSERT INTO students (full_name, programme, email, national_id) VALUES
 ('Chanda Mwila',   'BIT', 'chanda@example.zm',  '100001/10/1'),
 ('Mutale Banda',   'BIT', 'mutale@example.zm',  '100002/10/1'),
 ('Natasha Phiri',  'BSE', 'natasha@example.zm', '100003/10/1'),
 ('Joseph Tembo',   'BSE', 'joseph@example.zm',  '100004/10/1');

INSERT INTO grades (student_id, course_code, mark) VALUES
 (1,'BIT3360',72.5),(2,'BIT3360',64),(3,'BIT3360',81),(4,'BIT3360',58);

-- ---------- Audit triggers on grades ----------
DELIMITER //
CREATE TRIGGER trg_grades_update AFTER UPDATE ON grades FOR EACH ROW
BEGIN
  INSERT INTO audit_log (db_user, action, table_name, record_id, old_value, new_value)
  VALUES (USER(), 'UPDATE', 'grades', NEW.grade_id, OLD.mark, NEW.mark);
END//
CREATE TRIGGER trg_grades_insert AFTER INSERT ON grades FOR EACH ROW
BEGIN
  INSERT INTO audit_log (db_user, action, table_name, record_id, old_value, new_value)
  VALUES (USER(), 'INSERT', 'grades', NEW.grade_id, NULL, NEW.mark);
END//
CREATE TRIGGER trg_grades_delete AFTER DELETE ON grades FOR EACH ROW
BEGIN
  INSERT INTO audit_log (db_user, action, table_name, record_id, old_value, new_value)
  VALUES (USER(), 'DELETE', 'grades', OLD.grade_id, OLD.mark, NULL);
END//
DELIMITER ;

-- ---------- View hiding the sensitive column ----------
CREATE VIEW v_student_public AS
  SELECT student_id, full_name, programme, email FROM students;

-- Run as root AFTER 01_schema_and_data.sql
USE student_records;
DROP USER IF EXISTS 'registrar_user'@'localhost';
DROP USER IF EXISTS 'lecturer_user'@'localhost';
DROP USER IF EXISTS 'student_user'@'localhost';
DROP USER IF EXISTS 'app_user'@'localhost';

CREATE USER 'registrar_user'@'localhost' IDENTIFIED BY 'Reg#Pass2026';
CREATE USER 'lecturer_user'@'localhost'  IDENTIFIED BY 'Lec#Pass2026';
CREATE USER 'student_user'@'localhost'   IDENTIFIED BY 'Stu#Pass2026';
CREATE USER 'app_user'@'localhost'       IDENTIFIED BY 'App#Pass2026';

-- Registrar: full control of student data and grades (principle of least privilege still: no DROP/GRANT)
GRANT SELECT, INSERT, UPDATE, DELETE ON student_records.students TO 'registrar_user'@'localhost';
GRANT SELECT, INSERT, UPDATE, DELETE ON student_records.grades   TO 'registrar_user'@'localhost';
GRANT SELECT ON student_records.audit_log TO 'registrar_user'@'localhost';

-- Lecturer: read public student info (view), read and update grades only
GRANT SELECT ON student_records.v_student_public TO 'lecturer_user'@'localhost';
GRANT SELECT, UPDATE ON student_records.grades TO 'lecturer_user'@'localhost';

-- Student: read-only on the public view; no access to grades table or national_id
GRANT SELECT ON student_records.v_student_public TO 'student_user'@'localhost';

-- Application account used by the demo app (needs the tables it queries)
GRANT SELECT ON student_records.students  TO 'app_user'@'localhost';
GRANT SELECT ON student_records.app_users TO 'app_user'@'localhost';

FLUSH PRIVILEGES;

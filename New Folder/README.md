# Front end for the student_security database

1. Make sure MySQL is running and the `student_security` database, users and triggers exist.
2. In a terminal in this folder:
   pip install -r requirements.txt
   python app.py
3. Open http://127.0.0.1:5000 and log in with a MySQL account
   (demo_admin, demo_lecturer, demo_student or student_app) and its password.
4. Try Search, Update, Add, Delete and the Audit log page as each user.
   Allowed actions show a green message; refused ones show MySQL's error in red.

Demo only: sample data, local machine, no HTTPS.

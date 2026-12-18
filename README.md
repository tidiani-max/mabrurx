# 🕌 MabrurX
### Django + Firebase Haj & Umrah Management Platform

A Django web platform for managing pilgrims, agencies, and Haj/Umrah logs, backed by Firebase Firestore and JWT-authenticated REST APIs.

---

## ✨ Features

- **JWT Auth:** Protected API endpoints via Django REST Framework.
- **Firestore Storage:** Cloud data persistence for pilgrims, agencies, and logs.
- **Role Dashboards:** Dedicated views for Admin, Agency, and Pilgrim workflows.
- **Real-Time Logs:** Track Haj/Umrah updates and modular Django apps.

---

## 🚀 Getting Started

### Prerequisites
- Python **3.10+**, `pip`, Git
- Firebase project with a downloaded `serviceAccountKey.json`

### Installation

```bash
git clone [https://github.com/tidiani-max/mabrurx.git](https://github.com/tidiani-max/mabrurx.git)
cd mabrurx
python -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

### Environment & Firebase Setup
1. Create `.env` in the project root (never commit it):
   ```env
   SECRET_KEY=your-django-secret-key
   DEBUG=True
   FIREBASE_KEY=serviceAccountKey.json
   ```
2. In Firebase Console → **Project Settings → Service Accounts**, generate a private key and save it as `serviceAccountKey.json` in the project root.
3. Run migrations and start the server:
   ```bash
   python manage.py migrate
   python manage.py runserver
   ```

Open **`http://127.0.0.1:8000`**.

---

## 🧪 Testing

- **Web routes:** `/register/`, `/login/`, `/agency_dashboard`, `/government_dashboard`
- **Protected API example (Postman / cURL):**
  ```bash
  curl -H "Authorization: Bearer <token>" [http://127.0.0.1:8000/api/pilgrims/](http://127.0.0.1:8000/api/pilgrims/)
  ```

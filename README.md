# Task 03 — JWT-Based Authentication & Authorization

Implements secure user authentication using **JSON Web Tokens (JWT)** with bcrypt password hashing and Role-Based Access Control (RBAC).

## Features
- User registration with hashed passwords (bcrypt, 12 salt rounds)
- Login with JWT token generation
- Protected routes using Bearer token middleware
- Role-Based Access Control — roles: `user`, `owner`, `admin`
- Token expiry handling (24h default)
- Passwords never returned in responses

## Project Structure

```
task03-jwt-authentication/
├── server.js          # Main application
├── data/
│   └── auth.json      # Auto-created (gitignored)
├── package.json
├── .env
├── .env.example
├── .gitignore
└── README.md
```

## Setup

```bash
npm install
cp .env.example .env
# Edit .env and set a strong JWT_SECRET
npm start
# Server runs on http://localhost:3003
```

## Roles & Permissions

| Role | Access |
|------|--------|
| `user` | Register, Login, view own profile |
| `owner` | user + owner dashboard |
| `admin` | Full access — all users, delete users |

## API Endpoints

### Public Routes
| Method | Route | Description |
|--------|-------|-------------|
| POST | `/auth/register` | Register (role: user/owner/admin) |
| POST | `/auth/login` | Login, returns JWT token |

### Protected Routes (require `Authorization: Bearer <token>`)
| Method | Route | Roles | Description |
|--------|-------|-------|-------------|
| GET | `/profile` | Any | Own profile |
| GET | `/users` | Admin | All users |
| GET | `/users/:id` | Admin / Self | Single user |
| DELETE | `/users/:id` | Admin | Delete user |
| GET | `/owner/dashboard` | Owner, Admin | Owner dashboard |

## Example Flow

### 1. Register
```bash
curl -X POST http://localhost:3003/auth/register \
  -H "Content-Type: application/json" \
  -d '{"name": "Alice", "email": "alice@test.com", "password": "secret123", "role": "admin"}'
```

### 2. Login
```bash
curl -X POST http://localhost:3003/auth/login \
  -H "Content-Type: application/json" \
  -d '{"email": "alice@test.com", "password": "secret123"}'
# Returns: { "data": { "token": "eyJhbGci..." } }
```

### 3. Access protected route
```bash
curl http://localhost:3003/profile \
  -H "Authorization: Bearer eyJhbGci..."
```

### 4. Admin — get all users
```bash
curl http://localhost:3003/users \
  -H "Authorization: Bearer <admin_token>"
```

## Token Format

```
Authorization: Bearer <jwt_token>
```

JWT payload contains:
```json
{ "id": "uuid", "name": "Alice", "email": "alice@test.com", "role": "admin" }
```

## Tech Stack
- Node.js + Express.js
- jsonwebtoken (JWT)
- bcryptjs (password hashing)
- LowDB (persistent storage)
- dotenv



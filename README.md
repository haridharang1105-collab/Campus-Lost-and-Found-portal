# Campus Lost & Found Portal

A zero-budget, production-oriented web application for verified college students to report lost and found belongings, receive deterministic match suggestions, message privately in real time, and verify item ownership prior to campus handover.

## Tech Stack

- **Frontend:** React 19, Vite, JavaScript, Tailwind CSS v4, React Router v7, Lucide React
- **Backend (₹0 Free Tier):** Supabase Auth (Google OAuth + Auth Hook), PostgreSQL with Row Level Security, Supabase Storage, Supabase Realtime
- **Hosting:** Vercel (Static SPA)
- **Testing:** Vitest + React Testing Library

## Project Structure

```text
src/
  assets/
  components/
    common/
    layout/
    items/
    chat/
  pages/
  admin/
  features/
    authentication/
    matching/
    messaging/
    notifications/
    claims/
  services/
  hooks/
  context/
  utils/
  App.jsx
  main.jsx
supabase/
  migrations/
  tests/
```

## Local Setup (Phase 1)

1. Copy `.env.example` to `.env` and fill in your Supabase project URL, publishable key, and college email domain(s).
2. Install dependencies:
   ```bash
   npm install
   ```
3. Run the development server:
   ```bash
   npm run dev
   ```
4. Run tests and production build check:
   ```bash
   npm test
   npm run build
   ```

> **Security Note:** Never put `SUPABASE_SERVICE_ROLE_KEY` or secret keys in `.env` or any frontend code, and never commit `.env` files.

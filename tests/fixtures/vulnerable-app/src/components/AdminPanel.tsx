"use client";

export function AdminPanel() {
  const key = process.env.SUPABASE_SERVICE_ROLE_KEY;
  return <div>{key ? 'configured' : 'missing'}</div>;
}

import { createClient } from '@supabase/supabase-js';

export async function GET() {
  const admin = createClient(
    process.env.SUPABASE_URL!,
    process.env.SUPABASE_SERVICE_ROLE_KEY!,
  );
  const { data } = await admin.from('todos').select('*');
  return Response.json(data);
}
